/**
 * The "enclave" is where secrets live. Two implementations share one interface:
 *
 *  - TurnkeyEnclave: keys live in Turnkey secure enclaves. Every operation is
 *    stamped by the user's passkey in the browser, so neither this app's server
 *    nor Turnkey's parent organization can use them.
 *  - DevEnclave: software keys in localStorage. For trying the UI without
 *    Turnkey credentials. NOT SECURE; the UI says so loudly.
 */
import { TurnkeyClient, getWebAuthnAttestation } from "@turnkey/http";
import { WebauthnStamper } from "@turnkey/webauthn-stamper";
import { ed25519 } from "@noble/curves/ed25519.js";
import { enc, fromHex, toB64Url, toHex, fromB64Url } from "../shared/bytes";
import type { Attestation } from "./api";

export interface NewAccount {
  userName: string;
  challenge: string;
  attestation: Attestation;
}

export interface Enclave {
  readonly mode: "turnkey" | "dev";
  /** Prompts for a new passkey and returns what the server needs to create the account. */
  createCredential(userName: string): Promise<NewAccount>;
  /** Finds an existing passkey without any Turnkey call (discoverable credential). */
  discoverCredentialId(): Promise<string>;
  /** Deterministic Ed25519 signature (64 bytes) used as the vault root secret. */
  signMaster(subOrgId: string, keyAddress: string, payload: string): Promise<Uint8Array>;
  /** Creates the CA signing key (P-256) and returns its handle and compressed public key (hex). */
  createCaKey(subOrgId: string, name: string): Promise<{ keyId: string; publicKeyHex: string }>;
  /** ECDSA P-256 / SHA-256 over `data`, returned as raw r||s (64 bytes). */
  signCa(subOrgId: string, keyId: string, data: Uint8Array): Promise<Uint8Array>;
  /** Registers an additional passkey (backup device). */
  addPasskey(subOrgId: string, name: string): Promise<void>;
}

const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n));
const ab = (u: Uint8Array) => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;

/* ------------------------------ Turnkey ------------------------------ */

type ActivityLike = { id?: string; status?: string; result?: Record<string, unknown> };

export class TurnkeyEnclave implements Enclave {
  readonly mode = "turnkey" as const;
  private rpId = location.hostname;

  constructor(private baseUrl: string) {}

  private client(): TurnkeyClient {
    return new TurnkeyClient({ baseUrl: this.baseUrl }, new WebauthnStamper({ rpId: this.rpId, userVerification: "required" }));
  }

  private async passkey(userName: string): Promise<{ challenge: string; attestation: Attestation }> {
    const challenge = rand(32);
    const attestation = await getWebAuthnAttestation({
      publicKey: {
        rp: { id: this.rpId, name: "Frankenvault" },
        challenge: ab(challenge),
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        user: { id: ab(rand(16)), name: userName, displayName: userName },
        authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
        timeout: 120_000,
      },
    });
    return { challenge: toB64Url(challenge), attestation: attestation as unknown as Attestation };
  }

  async createCredential(userName: string): Promise<NewAccount> {
    const { challenge, attestation } = await this.passkey(userName);
    return { userName, challenge, attestation };
  }

  async discoverCredentialId(): Promise<string> {
    const cred = (await navigator.credentials.get({
      publicKey: { challenge: ab(rand(32)), rpId: this.rpId, userVerification: "required", timeout: 120_000 },
    })) as PublicKeyCredential | null;
    if (!cred) throw new Error("No passkey selected");
    return toB64Url(new Uint8Array(cred.rawId));
  }

  /** Submits an activity and waits for it to finish (activities can be asynchronous). */
  private async finish(act: ActivityLike, orgId: string): Promise<ActivityLike> {
    let a = act;
    for (let i = 0; i < 20 && a.status === "ACTIVITY_STATUS_PENDING"; i++) {
      await new Promise((r) => setTimeout(r, 500));
      a = (await this.client().getActivity({ organizationId: orgId, activityId: a.id! })).activity as ActivityLike;
    }
    if (a.status !== "ACTIVITY_STATUS_COMPLETED") throw new Error(`Turnkey activity ${a.status ?? "unknown"}`);
    return a;
  }

  private async sign(subOrgId: string, signWith: string, payload: string, encoding: string, hashFunction: string): Promise<{ r: string; s: string }> {
    const res = await this.client().signRawPayload({
      type: "ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2",
      timestampMs: String(Date.now()),
      organizationId: subOrgId,
      parameters: { signWith, payload, encoding, hashFunction } as never,
    });
    const done = await this.finish(res.activity as ActivityLike, subOrgId);
    const r = (done.result?.signRawPayloadResult ?? {}) as { r?: string; s?: string };
    if (!r.r || !r.s) throw new Error("Turnkey returned no signature");
    return { r: r.r, s: r.s };
  }

  async signMaster(subOrgId: string, keyAddress: string, payload: string): Promise<Uint8Array> {
    const { r, s } = await this.sign(subOrgId, keyAddress, payload, "PAYLOAD_ENCODING_TEXT_UTF8", "HASH_FUNCTION_NOT_APPLICABLE");
    return fromHex(r.padStart(64, "0") + s.padStart(64, "0"));
  }

  async createCaKey(subOrgId: string, name: string) {
    const res = await this.client().createPrivateKeys({
      type: "ACTIVITY_TYPE_CREATE_PRIVATE_KEYS_V2",
      timestampMs: String(Date.now()),
      organizationId: subOrgId,
      parameters: { privateKeys: [{ privateKeyName: name, curve: "CURVE_P256", privateKeyTags: [], addressFormats: [] }] },
    });
    const done = await this.finish(res.activity as ActivityLike, subOrgId);
    const keys = (done.result?.createPrivateKeysResultV2 as { privateKeys?: { privateKeyId: string }[] } | undefined)?.privateKeys;
    const keyId = keys?.[0]?.privateKeyId;
    if (!keyId) throw new Error("Turnkey did not return a key id");
    const pk = await this.client().getPrivateKey({ organizationId: subOrgId, privateKeyId: keyId });
    const publicKeyHex = pk.privateKey.publicKey;
    return { keyId, publicKeyHex };
  }

  async signCa(subOrgId: string, keyId: string, data: Uint8Array): Promise<Uint8Array> {
    const { r, s } = await this.sign(subOrgId, keyId, toHex(data), "PAYLOAD_ENCODING_HEXADECIMAL", "HASH_FUNCTION_SHA256");
    return fromHex(r.padStart(64, "0") + s.padStart(64, "0"));
  }

  async addPasskey(subOrgId: string, name: string): Promise<void> {
    const { challenge, attestation } = await this.passkey(name);
    const who = await this.client().getWhoami({ organizationId: subOrgId });
    const res = await this.client().createAuthenticators({
      type: "ACTIVITY_TYPE_CREATE_AUTHENTICATORS_V2",
      timestampMs: String(Date.now()),
      organizationId: subOrgId,
      parameters: {
        userId: who.userId,
        authenticators: [{ authenticatorName: name, challenge, attestation: attestation as never }],
      },
    });
    await this.finish(res.activity as ActivityLike, subOrgId);
  }
}

/* ------------------------------ Dev (insecure) ------------------------------ */

interface DevKeys {
  masterSeed: string;
  ca: Record<string, string>; // keyId -> pkcs8 b64url
}

export class DevEnclave implements Enclave {
  readonly mode = "dev" as const;

  private load(subOrgId: string): DevKeys {
    const raw = localStorage.getItem("fv.dev." + subOrgId);
    return raw ? (JSON.parse(raw) as DevKeys) : { masterSeed: toHex(rand(32)), ca: {} };
  }
  private save(subOrgId: string, k: DevKeys) {
    localStorage.setItem("fv.dev." + subOrgId, JSON.stringify(k));
  }

  async createCredential(userName: string): Promise<NewAccount> {
    const id = toB64Url(rand(16));
    return {
      userName,
      challenge: toB64Url(rand(32)),
      attestation: { credentialId: id, clientDataJson: "dev", attestationObject: "dev", transports: ["internal"] },
    };
  }
  async discoverCredentialId(): Promise<string> {
    throw new Error("Dev mode keeps accounts in this browser only");
  }
  async signMaster(subOrgId: string, _addr: string, payload: string): Promise<Uint8Array> {
    const k = this.load(subOrgId);
    this.save(subOrgId, k);
    return ed25519.sign(enc.encode(payload), fromHex(k.masterSeed));
  }
  async createCaKey(subOrgId: string, name: string) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const keyId = "dev-" + name + "-" + toB64Url(rand(6));
    const k = this.load(subOrgId);
    k.ca[keyId] = toB64Url(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)));
    this.save(subOrgId, k);
    return { keyId, publicKeyHex: toHex(new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey))) };
  }
  async signCa(subOrgId: string, keyId: string, data: Uint8Array): Promise<Uint8Array> {
    const pkcs8 = this.load(subOrgId).ca[keyId];
    if (!pkcs8) throw new Error("unknown dev key");
    const key = await crypto.subtle.importKey("pkcs8", ab(fromB64Url(pkcs8)), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    return new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, ab(data)));
  }
  async addPasskey(): Promise<void> {
    throw new Error("Not available in dev mode");
  }
}
