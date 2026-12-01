import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/server/app";
import { Store } from "../src/server/store";
import { DevProvisioner } from "../src/server/provisioner";
import type { Config } from "../src/server/config";
import { deriveVaultKeys, signRequest, type VaultKeys } from "../src/shared/vault-crypto";
import { enc, toHex } from "../src/shared/bytes";
import { ed25519 } from "@noble/curves/ed25519.js";

const cfg: Config = {
  port: 0, host: "127.0.0.1", mode: "dev", turnkeyBaseUrl: "https://api.example.test", dbPath: ":memory:",
  maxAccounts: 3, signupsPerHourPerIp: 100, maxItemsPerAccount: 2, maxItemBytes: 1000, staticDir: "dist", trustProxy: false,
};
const attestation = { credentialId: "cred-1", clientDataJson: "abc", attestationObject: "def", transports: ["internal"] };

let app: ReturnType<typeof createApp>;
let clock = 1_800_000_000_000;
let keys: VaultKeys;
let sub: string;

async function call(method: string, path: string, body?: unknown, signWith?: { keys: VaultKeys; sub: string; ts?: number }) {
  const raw = body === undefined ? new Uint8Array() : enc.encode(JSON.stringify(body));
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (signWith) {
    const ts = signWith.ts ?? clock;
    headers.authorization = `FV1 sub=${signWith.sub}, ts=${ts}, sig=${signRequest(signWith.keys.authSeed, method, path, ts, raw)}`;
  }
  return app.request(path, { method, headers, body: body === undefined ? undefined : raw });
}

async function signup() {
  const r = await call("POST", "/api/signup", { userName: "u", challenge: "challenge-12345", attestation });
  return (await r.json()) as { subOrgId: string; keyAddress: string; claimToken: string };
}

beforeEach(async () => {
  clock = 1_800_000_000_000;
  app = createApp({ cfg, store: new Store(":memory:"), provisioner: new DevProvisioner(), now: () => clock });
  keys = await deriveVaultKeys(ed25519.sign(enc.encode("x"), new Uint8Array(32).fill(7)));
  const s = await signup();
  sub = s.subOrgId;
  const claim = await call("POST", "/api/claim", { subOrgId: s.subOrgId, claimToken: s.claimToken, authPub: toHex(keys.authPub) });
  expect(claim.status).toBe(200);
});

describe("account lifecycle", () => {
  it("claim works once only", async () => {
    const r = await call("POST", "/api/claim", { subOrgId: sub, claimToken: "x".repeat(20), authPub: toHex(keys.authPub) });
    expect(r.status).toBe(403);
  });
  it("rejects a second claim even with the right token", async () => {
    const fresh = await signup();
    const body = { subOrgId: fresh.subOrgId, claimToken: fresh.claimToken, authPub: toHex(keys.authPub) };
    expect((await call("POST", "/api/claim", body)).status).toBe(200);
    expect((await call("POST", "/api/claim", body)).status).toBe(409);
  });
  it("caps total accounts", async () => {
    await signup();
    await signup();
    const r = await call("POST", "/api/signup", { userName: "u", challenge: "challenge-12345", attestation });
    expect(r.status).toBe(503);
  });
  it("exposes only public account info and finds accounts by credential", async () => {
    const r = await call("GET", `/api/account/${sub}`);
    expect(Object.keys(await r.json()).sort()).toEqual(["claimed", "keyAddress", "subOrgId"]);
    expect((await call("POST", "/api/lookup", { credentialId: "cred-1" })).status).toBe(200);
    expect((await call("POST", "/api/lookup", { credentialId: "nope" })).status).toBe(404);
  });
  it("validates signup input", async () => {
    expect((await call("POST", "/api/signup", { userName: "" })).status).toBe(400);
  });
});

describe("request authentication", () => {
  it("rejects missing, wrong-key, stale and replayed requests", async () => {
    expect((await call("GET", "/api/items")).status).toBe(401);
    const other = await deriveVaultKeys(ed25519.sign(enc.encode("x"), new Uint8Array(32).fill(9)));
    expect((await call("GET", "/api/items", undefined, { keys: other, sub })).status).toBe(401);
    expect((await call("GET", "/api/items", undefined, { keys, sub, ts: clock - 120_000 })).status).toBe(401);
    expect((await call("GET", "/api/items", undefined, { keys, sub })).status).toBe(200);
    expect((await call("GET", "/api/items", undefined, { keys, sub })).status).toBe(401); // identical signature replayed
  });
});

describe("items", () => {
  const put = (id: string, baseVersion: number, ct = "AAAA") => call("PUT", `/api/items/${id}`, { baseVersion, nonce: "AAAAAAAAAAAAAAAA", ct }, { keys, sub, ts: clock++ });

  it("creates, updates with optimistic versioning, lists and deletes", async () => {
    expect((await put("item-0001", 0)).status).toBe(200);
    expect((await put("item-0001", 0)).status).toBe(409);
    expect((await put("item-0001", 1, "BBBB")).status).toBe(200);
    const list = (await (await call("GET", "/api/items", undefined, { keys, sub, ts: clock++ })).json()) as { items: { version: number; ct: string }[] };
    expect(list.items).toHaveLength(1);
    expect(list.items[0]).toMatchObject({ version: 2, ct: "BBBB" });
    expect((await call("DELETE", "/api/items/item-0001?baseVersion=1", undefined, { keys, sub, ts: clock++ })).status).toBe(409);
    expect((await call("DELETE", "/api/items/item-0001?baseVersion=2", undefined, { keys, sub, ts: clock++ })).status).toBe(200);
  });
  it("enforces quotas and size limits", async () => {
    await put("item-0001", 0);
    await put("item-0002", 0);
    expect((await put("item-0003", 0)).status).toBe(429);
    expect((await put("item-0001", 1, "A".repeat(2000))).status).toBe(413);
  });
  it("rejects malformed ids and bodies", async () => {
    expect((await put("../x", 0)).status).toBe(404);
    expect((await call("PUT", "/api/items/item-0001", { nope: 1 }, { keys, sub, ts: clock++ })).status).toBe(400);
  });
  it("isolates accounts from each other", async () => {
    await put("item-0001", 0);
    const s2 = await signup();
    const k2 = await deriveVaultKeys(ed25519.sign(enc.encode("x"), new Uint8Array(32).fill(3)));
    await call("POST", "/api/claim", { subOrgId: s2.subOrgId, claimToken: s2.claimToken, authPub: toHex(k2.authPub) });
    const list = (await (await call("GET", "/api/items", undefined, { keys: k2, sub: s2.subOrgId, ts: clock++ })).json()) as { items: unknown[] };
    expect(list.items).toHaveLength(0);
    // account 2's key cannot act as account 1
    expect((await call("GET", "/api/items", undefined, { keys: k2, sub, ts: clock++ })).status).toBe(401);
  });
  it("sets security headers and never caches the API", async () => {
    const r = await call("GET", "/api/health");
    expect(r.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(r.headers.get("cache-control")).toBe("no-store");
  });
});
