import { enc } from "../shared/bytes";
import { signRequest, type SealedItem, type VaultKeys } from "../shared/vault-crypto";

export interface Attestation {
  credentialId: string;
  clientDataJson: string;
  attestationObject: string;
  transports: string[];
}

export interface ServerConfig {
  mode: "turnkey" | "dev";
  turnkeyBaseUrl: string;
}

export interface RemoteItem extends SealedItem {
  id: string;
  version: number;
  updatedAt: number;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string) {
    super(`${status} ${code}`);
  }
}

async function json<T>(res: Response): Promise<T> {
  const body = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new ApiError(res.status, body.error ?? "error");
  return body as T;
}

export const publicApi = {
  config: () => fetch("/api/config").then((r) => json<ServerConfig>(r)),
  signup: (b: { userName: string; challenge: string; attestation: Attestation }) =>
    fetch("/api/signup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) }).then((r) =>
      json<{ subOrgId: string; keyAddress: string; claimToken: string }>(r),
    ),
  claim: (b: { subOrgId: string; claimToken: string; authPub: string }) =>
    fetch("/api/claim", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) }).then((r) => json<{ ok: true }>(r)),
  account: (subOrgId: string) => fetch(`/api/account/${encodeURIComponent(subOrgId)}`).then((r) => json<{ subOrgId: string; keyAddress: string; claimed: boolean }>(r)),
  lookup: (credentialId: string) =>
    fetch("/api/lookup", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ credentialId }) }).then((r) =>
      json<{ subOrgId: string; keyAddress: string }>(r),
    ),
};

/** Signed client for the encrypted-item endpoints. */
export class VaultApi {
  constructor(private subOrgId: string, private keys: VaultKeys) {}

  private async req<T>(method: string, path: string, body?: unknown): Promise<T> {
    const raw = body === undefined ? new Uint8Array() : enc.encode(JSON.stringify(body));
    const ts = Date.now();
    const sig = signRequest(this.keys.authSeed, method, path, ts, raw);
    const res = await fetch(path, {
      method,
      headers: { authorization: `FV1 sub=${this.subOrgId}, ts=${ts}, sig=${sig}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
      body: body === undefined ? undefined : (raw as BodyInit),
    });
    return json<T>(res);
  }

  list() {
    return this.req<{ items: RemoteItem[] }>("GET", "/api/items").then((r) => r.items);
  }
  put(id: string, baseVersion: number, sealed: SealedItem) {
    return this.req<{ item: RemoteItem }>("PUT", `/api/items/${id}`, { baseVersion, ...sealed }).then((r) => r.item);
  }
  remove(id: string, baseVersion: number) {
    return this.req<{ ok: true }>("DELETE", `/api/items/${id}?baseVersion=${baseVersion}`);
  }
  destroy() {
    return this.req<{ ok: true }>("DELETE", "/api/account");
  }
}
