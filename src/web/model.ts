export interface Base {
  title: string;
  createdAt: number;
  updatedAt: number;
}

export interface LoginItem extends Base {
  kind: "login";
  url: string;
  username: string;
  password: string;
  totp: string;
  notes: string;
}

export interface NoteItem extends Base {
  kind: "note";
  notes: string;
}

/** The private CA. The root key lives in the enclave; only its handle and certificate are stored here. */
export interface CaItem extends Base {
  kind: "ca";
  keyId: string;
  publicKeyHex: string;
  rootCertPem: string;
  organization: string;
}

/** Optional software intermediate, signed by the enclave root. Lets you issue leaf certificates without a passkey touch. */
export interface IntermediateItem extends Base {
  kind: "intermediate";
  certPem: string;
  keyPkcs8: string;
}

export interface CertItem extends Base {
  kind: "cert";
  certKind: "server" | "client";
  subject: string;
  sans: string[];
  notAfter: string;
  certPem: string;
  chainPem: string;
  keyPkcs8: string;
  issuedBy: "root" | "intermediate";
}

export type VaultItem = LoginItem | NoteItem | CaItem | IntermediateItem | CertItem;
