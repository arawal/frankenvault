/**
 * Zero-knowledge vault cryptography.
 *
 * The root secret is never stored. It is re-derived on every unlock from a
 * deterministic Ed25519 signature produced inside a Turnkey secure enclave,
 * which only releases it after a passkey-stamped request from the account owner.
 *
 *   signature (64 bytes) --HKDF--> encKey  (AES-256-GCM, encrypts every item)
 *                        --HKDF--> authKey (Ed25519 seed, signs API requests)
 */
import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { dec, enc, fromB64, fromHex, toB64, toHex } from "./bytes.js";

const SALT = enc.encode("frankenvault/v1");

/** The exact text the enclave signs. Binds the derived key to one account. */
export function masterPayload(subOrgId: string): string {
  return `frankenvault/v1/master/${subOrgId}`;
}

export interface VaultKeys {
  encKey: CryptoKey;
  authSeed: Uint8Array;
  authPub: Uint8Array;
}

export async function deriveVaultKeys(masterSignature: Uint8Array): Promise<VaultKeys> {
  if (masterSignature.length !== 64) throw new Error("master signature must be 64 bytes");
  const encRaw = hkdf(sha256, masterSignature, SALT, enc.encode("enc"), 32);
  const authSeed = hkdf(sha256, masterSignature, SALT, enc.encode("auth"), 32);
  const encKey = await crypto.subtle.importKey("raw", encRaw as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
  encRaw.fill(0);
  return { encKey, authSeed, authPub: ed25519.getPublicKey(authSeed) };
}

export interface SealedItem {
  /** base64 */
  nonce: string;
  /** base64 */
  ct: string;
}

function aad(subOrgId: string, itemId: string): BufferSource {
  return enc.encode(`fv1|${subOrgId}|${itemId}`) as BufferSource;
}

export async function seal(keys: VaultKeys, subOrgId: string, itemId: string, plaintext: unknown): Promise<SealedItem> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const data = enc.encode(JSON.stringify(plaintext));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce as BufferSource, additionalData: aad(subOrgId, itemId) }, keys.encKey, data as BufferSource),
  );
  return { nonce: toB64(nonce), ct: toB64(ct) };
}

export async function open<T = unknown>(keys: VaultKeys, subOrgId: string, itemId: string, sealed: SealedItem): Promise<T> {
  const pt = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64(sealed.nonce) as BufferSource, additionalData: aad(subOrgId, itemId) },
      keys.encKey,
      fromB64(sealed.ct) as BufferSource,
    ),
  );
  return JSON.parse(dec.decode(pt)) as T;
}

/* ---------- request authentication (client signs, server verifies) ---------- */

export function canonicalRequest(method: string, path: string, ts: number, body: Uint8Array): Uint8Array {
  const bodyHash = toHex(sha256(body));
  return enc.encode(`FV1\n${method.toUpperCase()}\n${path}\n${ts}\n${bodyHash}`);
}

export function signRequest(authSeed: Uint8Array, method: string, path: string, ts: number, body: Uint8Array): string {
  return toHex(ed25519.sign(canonicalRequest(method, path, ts, body), authSeed));
}

export function verifyRequest(authPub: Uint8Array, sigHex: string, method: string, path: string, ts: number, body: Uint8Array): boolean {
  try {
    const sig = fromHex(sigHex);
    if (sig.length !== 64) return false;
    return ed25519.verify(sig, canonicalRequest(method, path, ts, body), authPub);
  } catch {
    return false;
  }
}
