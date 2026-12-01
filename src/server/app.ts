import { Hono, type Context } from "hono";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import type { Config } from "./config.js";
import { ConflictError, type Store } from "./store.js";
import type { Provisioner } from "./provisioner.js";
import { fromHex, toB64Url } from "../shared/bytes.js";
import { verifyRequest } from "../shared/vault-crypto.js";

const MAX_SKEW_MS = 60_000;
const ID = z.string().regex(/^[A-Za-z0-9_-]{8,64}$/);
const B64 = z.string().regex(/^[A-Za-z0-9+/]+={0,2}$/);

const SignupBody = z.object({
  userName: z.string().min(1).max(64),
  challenge: z.string().min(8).max(512),
  attestation: z.object({
    credentialId: z.string().min(1).max(1024),
    clientDataJson: z.string().min(1).max(4096),
    attestationObject: z.string().min(1).max(16384),
    transports: z.array(z.string().max(32)).max(8),
  }),
});
const ClaimBody = z.object({ subOrgId: z.string().min(8).max(64), claimToken: z.string().min(16).max(128), authPub: z.string().regex(/^[0-9a-f]{64}$/) });
const PutBody = z.object({ baseVersion: z.number().int().min(0), nonce: B64.max(64), ct: B64 });

export interface Deps {
  cfg: Config;
  store: Store;
  provisioner: Provisioner;
  now?: () => number;
}

class Bucket {
  private hits = new Map<string, number[]>();
  allow(key: string, limit: number, windowMs: number, now: number): boolean {
    const recent = (this.hits.get(key) ?? []).filter((t) => now - t < windowMs);
    if (recent.length >= limit) {
      this.hits.set(key, recent);
      return false;
    }
    recent.push(now);
    this.hits.set(key, recent);
    if (this.hits.size > 10_000) this.hits.clear();
    return true;
  }
}

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const safeEq = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export function createApp({ cfg, store, provisioner, now = Date.now }: Deps): Hono {
  const app = new Hono();
  const signups = new Bucket();
  const seen = new Map<string, number>(); // replay cache: signature -> expiry
  const clientIp = (c: Context): string => {
    if (cfg.trustProxy) return c.req.header("x-forwarded-for")?.split(",").pop()?.trim() ?? "unknown";
    const env = c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined;
    return env?.incoming?.socket?.remoteAddress ?? "local";
  };

  app.use("*", async (c, next) => {
    await next();
    const h = c.res.headers;
    h.set("X-Content-Type-Options", "nosniff");
    h.set("Referrer-Policy", "no-referrer");
    h.set("X-Frame-Options", "DENY");
    h.set("Cross-Origin-Opener-Policy", "same-origin");
    h.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    h.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    h.set(
      "Content-Security-Policy",
      `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ${cfg.turnkeyBaseUrl} https://api.pwnedpasswords.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`,
    );
    if (c.req.path.startsWith("/api/")) h.set("Cache-Control", "no-store");
  });

  app.get("/api/config", (c) => c.json({ mode: cfg.mode, turnkeyBaseUrl: cfg.turnkeyBaseUrl }));
  app.get("/api/health", (c) => c.json({ ok: true }));

  /* ---------------- account lifecycle (no secrets involved) ---------------- */

  app.post("/api/signup", async (c) => {
    const ip = clientIp(c);
    if (!signups.allow(ip, cfg.signupsPerHourPerIp, 3_600_000, now())) return c.json({ error: "rate_limited" }, 429);
    if (store.countAccounts() >= cfg.maxAccounts) return c.json({ error: "capacity" }, 503);
    const parsed = SignupBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "bad_request" }, 400);
    try {
      const { subOrgId, keyAddress } = await provisioner.createAccount(parsed.data.userName, parsed.data.challenge, parsed.data.attestation);
      const claimToken = toB64Url(randomBytes(32));
      store.createAccount({ subOrgId, keyAddress, claimHash: sha(claimToken), createdAt: now() });
      return c.json({ subOrgId, keyAddress, claimToken }, 201);
    } catch (e) {
      console.error("signup failed:", e instanceof Error ? e.message : "unknown");
      return c.json({ error: "provisioning_failed" }, 502);
    }
  });

  /** Binds the vault's request-signing public key to the account. Allowed once, only with the signup claim token. */
  app.post("/api/claim", async (c) => {
    const parsed = ClaimBody.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "bad_request" }, 400);
    const acct = store.getAccount(parsed.data.subOrgId);
    if (!acct || !safeEq(acct.claimHash, sha(parsed.data.claimToken))) return c.json({ error: "forbidden" }, 403);
    if (!store.setAuthPub(acct.subOrgId, parsed.data.authPub)) return c.json({ error: "already_claimed" }, 409);
    return c.json({ ok: true });
  });

  /** Public, non-secret: where to sign to derive the vault key. */
  app.get("/api/account/:subOrgId", (c) => {
    const a = store.getAccount(c.req.param("subOrgId"));
    if (!a) return c.json({ error: "not_found" }, 404);
    return c.json({ subOrgId: a.subOrgId, keyAddress: a.keyAddress, claimed: a.authPub !== null });
  });

  /** Lets a new device find its sub-organization from a discoverable passkey credential id. */
  app.post("/api/lookup", async (c) => {
    const ip = clientIp(c);
    if (!signups.allow("lookup:" + ip, 30, 3_600_000, now())) return c.json({ error: "rate_limited" }, 429);
    const body = z.object({ credentialId: z.string().min(1).max(1024) }).safeParse(await c.req.json().catch(() => null));
    if (!body.success) return c.json({ error: "bad_request" }, 400);
    const subOrgId = await provisioner.findByCredentialId(body.data.credentialId).catch(() => undefined);
    const acct = subOrgId ? store.getAccount(subOrgId) : undefined;
    if (!acct) return c.json({ error: "not_found" }, 404);
    return c.json({ subOrgId: acct.subOrgId, keyAddress: acct.keyAddress });
  });

  /* ---------------- encrypted item storage ---------------- */

  async function authed(c: Context): Promise<{ subOrgId: string; body: Uint8Array } | Response> {
    const header = c.req.header("authorization") ?? "";
    const m = /^FV1 sub=([A-Za-z0-9-]{8,64}), ts=(\d{10,16}), sig=([0-9a-f]{128})$/.exec(header);
    if (!m) return c.json({ error: "unauthorized" }, 401);
    const [, subOrgId, tsStr, sig] = m as unknown as [string, string, string, string];
    const ts = Number(tsStr);
    if (Math.abs(now() - ts) > MAX_SKEW_MS) return c.json({ error: "unauthorized" }, 401);
    const acct = store.getAccount(subOrgId);
    if (!acct?.authPub) return c.json({ error: "unauthorized" }, 401);
    const body = new Uint8Array(await c.req.arrayBuffer());
    const url = new URL(c.req.url);
    if (!verifyRequest(fromHex(acct.authPub), sig, c.req.method, url.pathname + url.search, ts, body)) return c.json({ error: "unauthorized" }, 401);
    for (const [k, exp] of seen) if (exp < now()) seen.delete(k);
    if (seen.has(sig)) return c.json({ error: "unauthorized" }, 401);
    seen.set(sig, now() + 2 * MAX_SKEW_MS);
    return { subOrgId, body };
  }

  app.get("/api/items", async (c) => {
    const a = await authed(c);
    if (a instanceof Response) return a;
    return c.json({ items: store.listItems(a.subOrgId) });
  });

  app.put("/api/items/:id", async (c) => {
    const a = await authed(c);
    if (a instanceof Response) return a;
    const id = ID.safeParse(c.req.param("id"));
    const body = PutBody.safeParse(safeJson(a.body));
    if (!id.success || !body.success) return c.json({ error: "bad_request" }, 400);
    if (body.data.ct.length * 0.75 > cfg.maxItemBytes) return c.json({ error: "too_large" }, 413);
    if (body.data.baseVersion === 0 && store.countItems(a.subOrgId) >= cfg.maxItemsPerAccount) return c.json({ error: "quota" }, 429);
    try {
      const item = store.putItem(a.subOrgId, id.data, body.data.baseVersion, body.data.nonce, body.data.ct, now());
      return c.json({ item });
    } catch (e) {
      if (e instanceof ConflictError) return c.json({ error: "conflict" }, 409);
      throw e;
    }
  });

  app.delete("/api/items/:id", async (c) => {
    const a = await authed(c);
    if (a instanceof Response) return a;
    const id = ID.safeParse(c.req.param("id"));
    const baseVersion = Number(c.req.query("baseVersion"));
    if (!id.success || !Number.isInteger(baseVersion) || baseVersion < 1) return c.json({ error: "bad_request" }, 400);
    try {
      store.deleteItem(a.subOrgId, id.data, baseVersion);
      return c.json({ ok: true });
    } catch (e) {
      if (e instanceof ConflictError) return c.json({ error: "conflict" }, 409);
      throw e;
    }
  });

  app.delete("/api/account", async (c) => {
    const a = await authed(c);
    if (a instanceof Response) return a;
    store.deleteAccount(a.subOrgId);
    return c.json({ ok: true });
  });

  app.onError((e, c) => {
    console.error("unhandled:", e instanceof Error ? e.message : "unknown");
    return c.json({ error: "internal" }, 500);
  });

  return app;
}

function safeJson(b: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder().decode(b));
  } catch {
    return null;
  }
}
