import { readFileSync } from "node:fs";

export interface Config {
  port: number;
  host: string;
  /** "turnkey" talks to a real Turnkey org. "dev" uses an in-browser software enclave (NOT secure; for trying the UI). */
  mode: "turnkey" | "dev";
  turnkeyBaseUrl: string;
  organizationId?: string;
  apiPublicKey?: string;
  apiPrivateKey?: string;
  dbPath: string;
  maxAccounts: number;
  signupsPerHourPerIp: number;
  maxItemsPerAccount: number;
  maxItemBytes: number;
  staticDir: string;
  /** Trust X-Forwarded-For for rate limiting. Enable only behind a proxy you control. */
  trustProxy: boolean;
}

function readTrim(path: string): string {
  return readFileSync(path, "utf8").trim();
}

/**
 * Credentials come from environment variables (production) or from a directory
 * holding `<name>.priv`, `<name>.pub`, `<name>.orgid` (local development).
 * Values are never logged.
 */
export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  let organizationId = env.TURNKEY_ORGANIZATION_ID;
  let apiPublicKey = env.TURNKEY_API_PUBLIC_KEY;
  let apiPrivateKey = env.TURNKEY_API_PRIVATE_KEY;
  const dir = env.TURNKEY_CREDENTIALS_DIR;
  if (dir && (!organizationId || !apiPublicKey || !apiPrivateKey)) {
    const name = env.TURNKEY_CREDENTIALS_NAME ?? "test1";
    organizationId ??= readTrim(`${dir}/${name}.orgid`);
    apiPublicKey ??= readTrim(`${dir}/${name}.pub`);
    apiPrivateKey ??= readTrim(`${dir}/${name}.priv`);
  }
  const mode = env.FV_MODE === "dev" ? "dev" : "turnkey";
  if (mode === "turnkey" && !(organizationId && apiPublicKey && apiPrivateKey)) {
    throw new Error("Turnkey credentials missing. Set TURNKEY_ORGANIZATION_ID, TURNKEY_API_PUBLIC_KEY, TURNKEY_API_PRIVATE_KEY (or TURNKEY_CREDENTIALS_DIR), or run with FV_MODE=dev.");
  }
  return {
    port: Number(env.PORT ?? 8787),
    host: env.HOST ?? "127.0.0.1",
    mode,
    turnkeyBaseUrl: env.TURNKEY_API_BASE_URL ?? "https://api.turnkey.com",
    organizationId,
    apiPublicKey,
    apiPrivateKey,
    dbPath: env.FV_DB ?? "data/frankenvault.db",
    maxAccounts: Number(env.FV_MAX_ACCOUNTS ?? 1000),
    signupsPerHourPerIp: Number(env.FV_SIGNUPS_PER_HOUR ?? 5),
    maxItemsPerAccount: Number(env.FV_MAX_ITEMS ?? 2000),
    maxItemBytes: Number(env.FV_MAX_ITEM_BYTES ?? 256 * 1024),
    staticDir: env.FV_STATIC_DIR ?? "dist",
    trustProxy: env.FV_TRUST_PROXY === "1",
  };
}
