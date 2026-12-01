/**
 * Private certificate authority built on @peculiar/x509.
 *
 * The CA private key never exists in this process. Every certificate is signed
 * by a `CertSigner`: in production that is a Turnkey enclave key (one
 * passkey-approved signature per certificate); for the optional software
 * intermediate it is a local WebCrypto key.
 */
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { p256 } from "@noble/curves/nist.js";
import { fromHex, toHex, concat } from "./bytes.js";

/** Signs a TBSCertificate. Must return the raw 64-byte ECDSA P-256 signature (r || s) over SHA-256. */
export interface CertSigner {
  sign(tbs: Uint8Array): Promise<Uint8Array>;
}

const SPKI_P256_PREFIX = fromHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");

/** Accepts a compressed (33B) or uncompressed (65B) P-256 point in hex and returns SPKI DER. */
export function p256HexToSpki(pubHex: string): Uint8Array {
  const point = p256.Point.fromHex(pubHex.toLowerCase()).toBytes(false);
  return concat(SPKI_P256_PREFIX, point);
}

const SIG_ALG = { name: "ECDSA", hash: "SHA-256", namedCurve: "P-256" } as const;

/** Minimal Crypto facade: everything is real WebCrypto except `sign`, which is delegated. */
function facade(signer: CertSigner): Crypto {
  const subtle = {
    sign: async (_alg: unknown, _key: unknown, data: BufferSource) => {
      const raw = await signer.sign(new Uint8Array(data as ArrayBuffer));
      if (raw.length !== 64) throw new Error("signer must return raw r||s (64 bytes)");
      return raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength) as ArrayBuffer;
    },
    digest: (a: AlgorithmIdentifier, d: BufferSource) => crypto.subtle.digest(a, d),
    importKey: (...args: unknown[]) => (crypto.subtle.importKey as (...a: unknown[]) => Promise<CryptoKey>)(...args),
    exportKey: (...args: unknown[]) => (crypto.subtle.exportKey as (...a: unknown[]) => Promise<ArrayBuffer>)(...args),
    verify: (...args: unknown[]) => (crypto.subtle.verify as (...a: unknown[]) => Promise<boolean>)(...args),
  };
  return { subtle, getRandomValues: (a: ArrayBufferView) => crypto.getRandomValues(a as Uint8Array<ArrayBuffer>) } as unknown as Crypto;
}

const SIGNING_KEY_PLACEHOLDER = {
  type: "private",
  extractable: false,
  algorithm: { ...SIG_ALG },
  usages: ["sign"],
} as unknown as CryptoKey;

function serial(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  b[0] = b[0]! & 0x7f; // keep positive
  if (b[0] === 0) b[0] = 1;
  return toHex(b);
}

export interface CaCertParams {
  commonName: string;
  organization?: string;
  /** SPKI DER of the CA public key. */
  spki: Uint8Array;
  signer: CertSigner;
  years: number;
  /** pathLenConstraint; 0 means "can only issue leaf certificates". */
  pathLen?: number;
  now?: Date;
}

function dn(cn: string, org?: string): string {
  const esc = (v: string) => v.replace(/([,+"\\<>;=#])/g, "\\$1");
  return `CN=${esc(cn)}${org ? `, O=${esc(org)}` : ""}`;
}

export async function createRootCertificate(p: CaCertParams): Promise<x509.X509Certificate> {
  const notBefore = new Date((p.now ?? new Date()).getTime() - 60_000);
  const notAfter = new Date(notBefore.getTime() + p.years * 365 * 86_400_000);
  const publicKey = new x509.PublicKey(p.spki as BufferSource as ArrayBuffer);
  const name = dn(p.commonName, p.organization);
  const c = facade(p.signer);
  return x509.X509CertificateGenerator.create(
    {
      serialNumber: serial(),
      subject: name,
      issuer: name,
      notBefore,
      notAfter,
      signingAlgorithm: SIG_ALG,
      publicKey,
      signingKey: SIGNING_KEY_PLACEHOLDER,
      extensions: [
        new x509.BasicConstraintsExtension(true, p.pathLen, true),
        new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true),
        await x509.SubjectKeyIdentifierExtension.create(publicKey, false, c),
      ],
    },
    c,
  );
}

export interface IssueParams {
  issuer: x509.X509Certificate;
  signer: CertSigner;
  subjectCn: string;
  sans: string[];
  days: number;
  /** SPKI DER of the subject key. */
  spki: Uint8Array;
  kind: "server" | "client" | "intermediate";
  now?: Date;
}

export function parseSan(s: string): { type: "dns" | "ip" | "email"; value: string } {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || s.includes(":")) return { type: "ip", value: s };
  if (s.includes("@")) return { type: "email", value: s };
  return { type: "dns", value: s };
}

export async function issueCertificate(p: IssueParams): Promise<x509.X509Certificate> {
  const now = p.now ?? new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  let notAfter = new Date(notBefore.getTime() + p.days * 86_400_000);
  // Never outlive the issuer.
  if (notAfter > p.issuer.notAfter) notAfter = p.issuer.notAfter;
  const publicKey = new x509.PublicKey(p.spki as BufferSource as ArrayBuffer);
  const c = facade(p.signer);
  const extensions: x509.Extension[] = [];
  if (p.kind === "intermediate") {
    extensions.push(new x509.BasicConstraintsExtension(true, 0, true));
    extensions.push(new x509.KeyUsagesExtension(x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign, true));
  } else {
    extensions.push(new x509.BasicConstraintsExtension(false, undefined, true));
    extensions.push(new x509.KeyUsagesExtension(x509.KeyUsageFlags.digitalSignature | x509.KeyUsageFlags.keyAgreement, true));
    extensions.push(
      new x509.ExtendedKeyUsageExtension(p.kind === "server" ? [x509.ExtendedKeyUsage.serverAuth] : [x509.ExtendedKeyUsage.clientAuth]),
    );
    const names = [p.subjectCn, ...p.sans].filter((v, i, a) => v && a.indexOf(v) === i).map(parseSan);
    if (p.kind === "server" && names.length > 0) extensions.push(new x509.SubjectAlternativeNameExtension(names.map((n) => ({ type: n.type, value: n.value }))));
  }
  extensions.push(await x509.SubjectKeyIdentifierExtension.create(publicKey, false, c));
  extensions.push(await x509.AuthorityKeyIdentifierExtension.create(p.issuer, false, c));
  return x509.X509CertificateGenerator.create(
    {
      serialNumber: serial(),
      subject: dn(p.subjectCn),
      issuer: p.issuer.subjectName,
      notBefore,
      notAfter,
      signingAlgorithm: SIG_ALG,
      publicKey,
      signingKey: SIGNING_KEY_PLACEHOLDER,
      extensions,
    },
    c,
  );
}

/** Software signer around a WebCrypto P-256 private key (used for the optional intermediate and tests). */
export function localSigner(privateKey: CryptoKey): CertSigner {
  return {
    async sign(tbs) {
      return new Uint8Array(await crypto.subtle.sign(SIG_ALG, privateKey, tbs as BufferSource));
    },
  };
}

export async function generateLeafKey(): Promise<{ spki: Uint8Array; pkcs8: Uint8Array; privateKey: CryptoKey }> {
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return {
    spki: new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey)),
    pkcs8: new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)),
    privateKey: kp.privateKey,
  };
}

export function pemFromDer(der: Uint8Array, label: string): string {
  let b64 = "";
  for (const b of der) b64 += String.fromCharCode(b);
  b64 = btoa(b64);
  return `-----BEGIN ${label}-----\n${b64.match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`;
}

export async function verifyChain(leaf: x509.X509Certificate, issuer: x509.X509Certificate, at = new Date()): Promise<boolean> {
  return leaf.verify({ publicKey: issuer, date: at, signatureOnly: false });
}

export interface CertSummary {
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string;
  notAfter: string;
  isCa: boolean;
  sans: string[];
}

export function summarize(cert: x509.X509Certificate): CertSummary {
  const san = cert.getExtension(x509.SubjectAlternativeNameExtension);
  const bc = cert.getExtension(x509.BasicConstraintsExtension);
  return {
    subject: cert.subject,
    issuer: cert.issuer,
    serial: cert.serialNumber,
    notBefore: cert.notBefore.toISOString(),
    notAfter: cert.notAfter.toISOString(),
    isCa: bc?.ca ?? false,
    sans: san ? san.names.items.map((n) => n.value) : [],
  };
}

export function daysLeft(notAfterIso: string, now = new Date()): number {
  return Math.floor((new Date(notAfterIso).getTime() - now.getTime()) / 86_400_000);
}
