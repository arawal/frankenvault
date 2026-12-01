/**
 * Optional "trusted device" cache. Opt-in, off by default.
 *
 * Trade-off: skips the enclave (saves one Turnkey signature per unlock) at the cost of
 * letting anyone with this browser profile open the vault until the TTL ends. The master
 * signature is encrypted with a NON-extractable AES key kept in IndexedDB, so a copied
 * database file alone is not enough, but script running in this origin could use it.
 */
const DB = "fv-trusted";
const STORE = "s";
export const TTL_MS = 12 * 60 * 60 * 1000;

interface Row {
  key: CryptoKey;
  iv: Uint8Array;
  ct: ArrayBuffer;
  expires: number;
}

function db(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open(DB, 1);
    r.onupgradeneeded = () => r.result.createObjectStore(STORE);
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await db();
  return new Promise((res, rej) => {
    const q = f(d.transaction(STORE, mode).objectStore(STORE));
    q.onsuccess = () => res(q.result);
    q.onerror = () => rej(q.error);
  });
}

export function enabled(): boolean {
  return localStorage.getItem("fv.trust") === "1";
}

export function setEnabled(on: boolean) {
  if (on) localStorage.setItem("fv.trust", "1");
  else localStorage.removeItem("fv.trust");
}

export async function save(subOrgId: string, masterSig: Uint8Array): Promise<void> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, key, masterSig as BufferSource);
  const row: Row = { key, iv, ct, expires: Date.now() + TTL_MS };
  await tx("readwrite", (s) => s.put(row, subOrgId));
}

export async function load(subOrgId: string): Promise<Uint8Array | null> {
  const row = (await tx("readonly", (s) => s.get(subOrgId) as IDBRequest<Row | undefined>)) as Row | undefined;
  if (!row) return null;
  if (row.expires < Date.now()) {
    await clear(subOrgId);
    return null;
  }
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: row.iv as BufferSource }, row.key, row.ct));
  } catch {
    return null;
  }
}

export async function clear(subOrgId: string): Promise<void> {
  await tx("readwrite", (s) => s.delete(subOrgId));
}
