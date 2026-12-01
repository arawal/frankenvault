import "reflect-metadata";
import { describe, expect, it } from "vitest";
import fc from "fast-check";
import * as x509 from "@peculiar/x509";
import { ed25519 } from "@noble/curves/ed25519.js";
import { deriveVaultKeys, open, seal, signRequest, verifyRequest, masterPayload } from "../src/shared/vault-crypto";
import { generatePassword, estimateBits, pwnedCount } from "../src/shared/password";
import { base32Decode, totp } from "../src/shared/totp";
import { createRootCertificate, generateLeafKey, issueCertificate, localSigner, p256HexToSpki, verifyChain, summarize, daysLeft } from "../src/shared/pki";
import { enc, fromHex, toHex } from "../src/shared/bytes";

const sig = (n: number) => ed25519.sign(enc.encode(masterPayload("org-" + n)), new Uint8Array(32).fill(n));

describe("vault crypto", () => {
  it("round-trips any JSON value (property)", async () => {
    const keys = await deriveVaultKeys(sig(1));
    await fc.assert(
      fc.asyncProperty(fc.jsonValue(), fc.uuid(), async (value, id) => {
        const sealed = await seal(keys, "org", id, value);
        expect(await open(keys, "org", id, sealed)).toEqual(JSON.parse(JSON.stringify(value)));
      }),
      { numRuns: 60 },
    );
  });

  it("is deterministic per signature and differs across signatures", async () => {
    const a = await deriveVaultKeys(sig(1));
    const b = await deriveVaultKeys(sig(1));
    const c = await deriveVaultKeys(sig(2));
    expect(toHex(a.authPub)).toBe(toHex(b.authPub));
    expect(toHex(a.authPub)).not.toBe(toHex(c.authPub));
  });

  it("rejects tampering, wrong key, and item/account swaps", async () => {
    const k1 = await deriveVaultKeys(sig(1));
    const k2 = await deriveVaultKeys(sig(2));
    const s = await seal(k1, "org", "item-a", { p: "secret" });
    await expect(open(k2, "org", "item-a", s)).rejects.toThrow();
    await expect(open(k1, "org", "item-b", s)).rejects.toThrow();
    await expect(open(k1, "other-org", "item-a", s)).rejects.toThrow();
    const flipped = { ...s, ct: (s.ct[0] === "A" ? "B" : "A") + s.ct.slice(1) };
    await expect(open(k1, "org", "item-a", flipped)).rejects.toThrow();
  });

  it("never reuses a nonce", async () => {
    const k = await deriveVaultKeys(sig(1));
    const seen = new Set<string>();
    for (let i = 0; i < 500; i++) seen.add((await seal(k, "o", "i", 1)).nonce);
    expect(seen.size).toBe(500);
  });

  it("signs and verifies requests; any change breaks it", async () => {
    const k = await deriveVaultKeys(sig(1));
    const body = enc.encode('{"a":1}');
    const s = signRequest(k.authSeed, "PUT", "/api/items/x", 1000, body);
    expect(verifyRequest(k.authPub, s, "PUT", "/api/items/x", 1000, body)).toBe(true);
    expect(verifyRequest(k.authPub, s, "PUT", "/api/items/y", 1000, body)).toBe(false);
    expect(verifyRequest(k.authPub, s, "PUT", "/api/items/x", 1001, body)).toBe(false);
    expect(verifyRequest(k.authPub, s, "PUT", "/api/items/x", 1000, enc.encode("{}"))).toBe(false);
    expect(verifyRequest(k.authPub, "zz", "PUT", "/api/items/x", 1000, body)).toBe(false);
  });
});

describe("password tools", () => {
  it("honours length and character sets (property)", () => {
    fc.assert(
      fc.property(fc.integer({ min: 4, max: 64 }), (length) => {
        const pw = generatePassword({ length, lower: true, upper: true, digits: true, symbols: true });
        expect(pw).toHaveLength(length);
        expect(pw).toMatch(/[a-z]/);
        expect(pw).toMatch(/[A-Z]/);
        expect(pw).toMatch(/[2-9]/);
        expect(pw).toMatch(/[^a-zA-Z0-9]/);
      }),
    );
    expect(() => generatePassword({ length: 10, lower: false, upper: false, digits: false, symbols: false })).toThrow();
  });
  it("estimates entropy", () => {
    expect(estimateBits("")).toBe(0);
    expect(estimateBits("aaaaaaaa")).toBe(Math.round(8 * Math.log2(26)));
  });
  it("sends only a 5 char hash prefix to the breach API", async () => {
    let url = "";
    const fake = (async (u: string) => {
      url = u;
      return new Response("0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n");
    }) as unknown as typeof fetch;
    expect(await pwnedCount("password", fake)).toBe(0);
    expect(url).toBe("https://api.pwnedpasswords.com/range/5BAA6");
  });
});

describe("totp", () => {
  it("matches RFC 6238 SHA1 vectors", async () => {
    const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // "12345678901234567890"
    expect(base32Decode(secret)).toHaveLength(20);
    expect(await totp(secret, 59_000, 8)).toBe("94287082");
    expect(await totp(secret, 1_111_111_109_000, 8)).toBe("07081804");
    expect(await totp(secret, 2_000_000_000_000, 8)).toBe("69279037");
  });
});

describe("private CA", () => {
  async function mkCa() {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const signer = localSigner(kp.privateKey);
    const root = await createRootCertificate({ commonName: "Test Root", organization: "Frankenvault", spki, signer, years: 10, pathLen: 1 });
    return { root, signer, kp, spki };
  }

  it("self-signed root verifies and is a CA", async () => {
    const { root } = await mkCa();
    expect(await root.verify()).toBe(true);
    expect(summarize(root).isCa).toBe(true);
  });

  it("issues a server leaf that chains to the root with SANs", async () => {
    const { root, signer } = await mkCa();
    const leaf = await generateLeafKey();
    const cert = await issueCertificate({ issuer: root, signer, subjectCn: "app.internal", sans: ["app.internal", "10.0.0.5", "api.internal"], days: 90, spki: leaf.spki, kind: "server" });
    expect(await verifyChain(cert, root)).toBe(true);
    const s = summarize(cert);
    expect(s.isCa).toBe(false);
    expect(s.sans).toEqual(["app.internal", "10.0.0.5", "api.internal"]);
    expect(daysLeft(s.notAfter)).toBeGreaterThanOrEqual(89);
    expect(cert.getExtension(x509.ExtendedKeyUsageExtension)?.usages).toContain(x509.ExtendedKeyUsage.serverAuth);
  });

  it("caps validity at the issuer's expiry", async () => {
    const { root, signer } = await mkCa();
    const leaf = await generateLeafKey();
    const cert = await issueCertificate({ issuer: root, signer, subjectCn: "x", sans: [], days: 365 * 50, spki: leaf.spki, kind: "client" });
    expect(cert.notAfter.getTime()).toBeLessThanOrEqual(root.notAfter.getTime());
  });

  it("rejects a leaf signed by a different key", async () => {
    const a = await mkCa();
    const b = await mkCa();
    const leaf = await generateLeafKey();
    const cert = await issueCertificate({ issuer: a.root, signer: b.signer, subjectCn: "evil", sans: [], days: 30, spki: leaf.spki, kind: "server" });
    expect(await verifyChain(cert, a.root)).toBe(false);
  });

  it("supports a software intermediate under a root", async () => {
    const { root, signer } = await mkCa();
    const ik = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const ispki = new Uint8Array(await crypto.subtle.exportKey("spki", ik.publicKey));
    const inter = await issueCertificate({ issuer: root, signer, subjectCn: "Test Intermediate", sans: [], days: 1000, spki: ispki, kind: "intermediate" });
    const leaf = await generateLeafKey();
    const cert = await issueCertificate({ issuer: inter, signer: localSigner(ik.privateKey), subjectCn: "svc", sans: ["svc.local"], days: 30, spki: leaf.spki, kind: "server" });
    expect(await verifyChain(inter, root)).toBe(true);
    expect(await verifyChain(cert, inter)).toBe(true);
  });

  it("converts compressed P-256 keys to SPKI", async () => {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const compressed = new Uint8Array(33);
    compressed[0] = raw[64]! % 2 === 0 ? 2 : 3;
    compressed.set(raw.slice(1, 33), 1);
    const spki = p256HexToSpki(toHex(compressed));
    expect(toHex(spki)).toBe(toHex(new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey))));
    expect(fromHex(toHex(spki))).toHaveLength(91);
  });
});
