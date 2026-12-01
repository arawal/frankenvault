import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { fromB64Url, toB64Url, toHex } from "../shared/bytes";
import { deriveVaultKeys, masterPayload, open, seal, type VaultKeys } from "../shared/vault-crypto";
import {
  createRootCertificate, generateLeafKey, issueCertificate, localSigner, p256HexToSpki, pemFromDer, type CertSigner,
} from "../shared/pki";
import { VaultApi, ApiError, publicApi } from "./api";
import type { Enclave } from "./enclave";
import * as trusted from "./trusted";
import type { CaItem, CertItem, IntermediateItem, VaultItem } from "./model";

export interface Entry {
  id: string;
  version: number;
  data: VaultItem;
}

const LAST_KEY = "fv.account";
const newId = () => toB64Url(crypto.getRandomValues(new Uint8Array(16)));

/** Everything the signed-in user can do. Keys live only in this object, in memory. */
export class Session {
  entries = new Map<string, Entry>();
  private api: VaultApi;

  private constructor(readonly subOrgId: string, private keyAddress: string, private keys: VaultKeys, private enclave: Enclave) {
    this.api = new VaultApi(subOrgId, keys);
  }

  static rememberedAccount(): { subOrgId: string; keyAddress: string } | null {
    const raw = localStorage.getItem(LAST_KEY);
    return raw ? (JSON.parse(raw) as { subOrgId: string; keyAddress: string }) : null;
  }

  static forget() {
    localStorage.removeItem(LAST_KEY);
  }

  /** New account: passkey -> sub-organization -> derive keys -> bind them to the account. */
  static async signUp(enclave: Enclave, userName: string): Promise<Session> {
    const cred = await enclave.createCredential(userName);
    const acct = await publicApi.signup(cred);
    const s = await Session.derive(enclave, acct.subOrgId, acct.keyAddress);
    await publicApi.claim({ subOrgId: acct.subOrgId, claimToken: acct.claimToken, authPub: toHex(s.keys.authPub) });
    localStorage.setItem(LAST_KEY, JSON.stringify({ subOrgId: acct.subOrgId, keyAddress: acct.keyAddress }));
    return s;
  }

  /** Existing account on this device, or discovered from the passkey on a new one. */
  static async signIn(enclave: Enclave): Promise<Session> {
    let acct = Session.rememberedAccount();
    if (!acct) {
      const credentialId = await enclave.discoverCredentialId();
      acct = await publicApi.lookup(credentialId);
      localStorage.setItem(LAST_KEY, JSON.stringify(acct));
    }
    const s = await Session.derive(enclave, acct.subOrgId, acct.keyAddress, true);
    await s.refresh();
    return s;
  }

  private static async derive(enclave: Enclave, subOrgId: string, keyAddress: string, useCache = false): Promise<Session> {
    let sig = useCache && trusted.enabled() ? await trusted.load(subOrgId) : null;
    if (!sig) {
      sig = await enclave.signMaster(subOrgId, keyAddress, masterPayload(subOrgId));
      if (trusted.enabled()) await trusted.save(subOrgId, sig.slice());
    }
    const keys = await deriveVaultKeys(sig);
    sig.fill(0);
    return new Session(subOrgId, keyAddress, keys, enclave);
  }

  /** Explicit lock: also forgets the trusted-device cache. */
  forgetDevice(): Promise<void> {
    return trusted.clear(this.subOrgId);
  }

  async refresh(): Promise<void> {
    const remote = await this.api.list();
    const next = new Map<string, Entry>();
    for (const r of remote) {
      try {
        next.set(r.id, { id: r.id, version: r.version, data: await open<VaultItem>(this.keys, this.subOrgId, r.id, r) });
      } catch {
        throw new Error("Could not decrypt your vault. The enclave key may have changed.");
      }
    }
    this.entries = next;
  }

  list<K extends VaultItem["kind"]>(kind: K): (Entry & { data: Extract<VaultItem, { kind: K }> })[] {
    return [...this.entries.values()].filter((e) => e.data.kind === kind).sort((a, b) => b.data.updatedAt - a.data.updatedAt) as never;
  }

  async save(data: VaultItem, id?: string): Promise<Entry> {
    const cur = id ? this.entries.get(id) : undefined;
    const itemId = id ?? newId();
    const sealed = await seal(this.keys, this.subOrgId, itemId, data);
    try {
      const r = await this.api.put(itemId, cur?.version ?? 0, sealed);
      const e = { id: itemId, version: r.version, data };
      this.entries.set(itemId, e);
      return e;
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        await this.refresh();
        throw new Error("This item changed on another device. Reloaded; please retry.");
      }
      throw err;
    }
  }

  async remove(id: string): Promise<void> {
    const cur = this.entries.get(id);
    if (!cur) return;
    await this.api.remove(id, cur.version);
    this.entries.delete(id);
  }

  async destroyAccount(): Promise<void> {
    await this.api.destroy();
    Session.forget();
  }

  addPasskey(name: string) {
    return this.enclave.addPasskey(this.subOrgId, name);
  }

  /* ---------------------------- certificate authority ---------------------------- */

  private rootSigner(ca: CaItem): CertSigner {
    return { sign: (tbs) => this.enclave.signCa(this.subOrgId, ca.keyId, tbs) };
  }

  get ca(): (Entry & { data: CaItem }) | undefined {
    return this.list("ca")[0];
  }

  /** Creates the enclave-held root key and self-signs the root certificate. Two passkey approvals. */
  async createCa(commonName: string, organization: string, years: number): Promise<Entry> {
    const { keyId, publicKeyHex } = await this.enclave.createCaKey(this.subOrgId, "frankenvault-root-ca");
    const spki = p256HexToSpki(publicKeyHex);
    const signer: CertSigner = { sign: (tbs) => this.enclave.signCa(this.subOrgId, keyId, tbs) };
    const root = await createRootCertificate({ commonName, organization, spki, signer, years, pathLen: 1 });
    const now = Date.now();
    return this.save({ kind: "ca", title: commonName, keyId, publicKeyHex, rootCertPem: root.toString("pem"), organization, createdAt: now, updatedAt: now });
  }

  /** Mints a software intermediate signed by the root (one passkey approval) to make later issuance free. */
  async createIntermediate(): Promise<Entry> {
    const ca = this.ca;
    if (!ca) throw new Error("Create the CA first");
    const root = new x509.X509Certificate(ca.data.rootCertPem);
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const cert = await issueCertificate({
      issuer: root, signer: this.rootSigner(ca.data), subjectCn: `${ca.data.title} Intermediate`, sans: [], days: 1095, spki, kind: "intermediate",
    });
    const now = Date.now();
    const data: IntermediateItem = {
      kind: "intermediate", title: `${ca.data.title} Intermediate`, certPem: cert.toString("pem"),
      keyPkcs8: toB64Url(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey))), createdAt: now, updatedAt: now,
    };
    return this.save(data);
  }

  get intermediate(): (Entry & { data: IntermediateItem }) | undefined {
    return this.list("intermediate")[0];
  }

  async issue(opts: { commonName: string; sans: string[]; days: number; kind: "server" | "client"; via: "root" | "intermediate" }): Promise<Entry> {
    const ca = this.ca;
    if (!ca) throw new Error("Create the CA first");
    const rootCert = new x509.X509Certificate(ca.data.rootCertPem);
    const leaf = await generateLeafKey();
    let issuer = rootCert;
    let signer: CertSigner = this.rootSigner(ca.data);
    let chainPem = rootCert.toString("pem");
    if (opts.via === "intermediate") {
      const inter = this.intermediate;
      if (!inter) throw new Error("Create the intermediate first");
      issuer = new x509.X509Certificate(inter.data.certPem);
      const k = await crypto.subtle.importKey("pkcs8", fromB64Url(inter.data.keyPkcs8) as BufferSource, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
      signer = localSigner(k);
      chainPem = inter.data.certPem + rootCert.toString("pem");
    }
    const cert = await issueCertificate({ issuer, signer, subjectCn: opts.commonName, sans: opts.sans, days: opts.days, spki: leaf.spki, kind: opts.kind });
    const now = Date.now();
    const data: CertItem = {
      kind: "cert", title: opts.commonName, certKind: opts.kind, subject: opts.commonName, sans: opts.sans,
      notAfter: cert.notAfter.toISOString(), certPem: cert.toString("pem"), chainPem,
      keyPkcs8: pemFromDer(leaf.pkcs8, "PRIVATE KEY"), issuedBy: opts.via, createdAt: now, updatedAt: now,
    };
    return this.save(data);
  }
}
