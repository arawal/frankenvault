import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

export interface Account {
  subOrgId: string;
  keyAddress: string;
  claimHash: string;
  authPub: string | null;
  createdAt: number;
}

export interface StoredItem {
  id: string;
  version: number;
  nonce: string;
  ct: string;
  updatedAt: number;
}

export class ConflictError extends Error {}

/**
 * Storage only ever sees ciphertext. Swap this class for DynamoDB/Postgres to scale
 * horizontally: the contract is two tables with optimistic versioning per item.
 */
export class Store {
  private db: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS accounts (
        sub_org_id TEXT PRIMARY KEY,
        key_address TEXT NOT NULL,
        claim_hash TEXT NOT NULL,
        auth_pub TEXT,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS items (
        sub_org_id TEXT NOT NULL,
        id TEXT NOT NULL,
        version INTEGER NOT NULL,
        nonce TEXT NOT NULL,
        ct TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (sub_org_id, id)
      );
    `);
  }

  countAccounts(): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM accounts").get() as { n: number }).n;
  }

  createAccount(a: Omit<Account, "authPub">): void {
    this.db
      .prepare("INSERT INTO accounts (sub_org_id, key_address, claim_hash, auth_pub, created_at) VALUES (?, ?, ?, NULL, ?)")
      .run(a.subOrgId, a.keyAddress, a.claimHash, a.createdAt);
  }

  getAccount(subOrgId: string): Account | undefined {
    const r = this.db.prepare("SELECT * FROM accounts WHERE sub_org_id = ?").get(subOrgId) as Record<string, unknown> | undefined;
    if (!r) return undefined;
    return {
      subOrgId: r.sub_org_id as string,
      keyAddress: r.key_address as string,
      claimHash: r.claim_hash as string,
      authPub: (r.auth_pub as string | null) ?? null,
      createdAt: r.created_at as number,
    };
  }

  /** Sets the auth key once. Returns false if one is already registered. */
  setAuthPub(subOrgId: string, authPub: string): boolean {
    const r = this.db.prepare("UPDATE accounts SET auth_pub = ? WHERE sub_org_id = ? AND auth_pub IS NULL").run(authPub, subOrgId);
    return Number(r.changes) === 1;
  }

  listItems(subOrgId: string): StoredItem[] {
    const rows = this.db.prepare("SELECT id, version, nonce, ct, updated_at FROM items WHERE sub_org_id = ? ORDER BY updated_at DESC").all(subOrgId) as Record<string, unknown>[];
    return rows.map(rowToItem);
  }

  countItems(subOrgId: string): number {
    return (this.db.prepare("SELECT COUNT(*) AS n FROM items WHERE sub_org_id = ?").get(subOrgId) as { n: number }).n;
  }

  /** baseVersion 0 = create. Throws ConflictError if the stored version differs. */
  putItem(subOrgId: string, id: string, baseVersion: number, nonce: string, ct: string, now = Date.now()): StoredItem {
    const cur = this.db.prepare("SELECT version FROM items WHERE sub_org_id = ? AND id = ?").get(subOrgId, id) as { version: number } | undefined;
    if ((cur?.version ?? 0) !== baseVersion) throw new ConflictError(`version is ${cur?.version ?? 0}`);
    const version = baseVersion + 1;
    this.db
      .prepare(
        `INSERT INTO items (sub_org_id, id, version, nonce, ct, updated_at) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (sub_org_id, id) DO UPDATE SET version = excluded.version, nonce = excluded.nonce, ct = excluded.ct, updated_at = excluded.updated_at`,
      )
      .run(subOrgId, id, version, nonce, ct, now);
    return { id, version, nonce, ct, updatedAt: now };
  }

  deleteItem(subOrgId: string, id: string, baseVersion: number): void {
    const cur = this.db.prepare("SELECT version FROM items WHERE sub_org_id = ? AND id = ?").get(subOrgId, id) as { version: number } | undefined;
    if (!cur) return;
    if (cur.version !== baseVersion) throw new ConflictError(`version is ${cur.version}`);
    this.db.prepare("DELETE FROM items WHERE sub_org_id = ? AND id = ?").run(subOrgId, id);
  }

  deleteAccount(subOrgId: string): void {
    this.db.prepare("DELETE FROM items WHERE sub_org_id = ?").run(subOrgId);
    this.db.prepare("DELETE FROM accounts WHERE sub_org_id = ?").run(subOrgId);
  }

  close(): void {
    this.db.close();
  }
}

function rowToItem(r: Record<string, unknown>): StoredItem {
  return { id: r.id as string, version: r.version as number, nonce: r.nonce as string, ct: r.ct as string, updatedAt: r.updated_at as number };
}
