# Frankenvault: design

## Shape

```
Browser (all secrets, all crypto)                       Server (Hono, ciphertext only)        Turnkey
─────────────────────────────────                       ──────────────────────────────        ───────
passkey (WebAuthn) ──stamp──────────────────────────────────────────────────────────────────▶ user's sub-org
   │  sign "frankenvault/v1/master/<subOrg>" (Ed25519) ◀──────────────── 64-byte signature ───┘
   ▼
HKDF ─▶ encKey (AES-GCM)   ─▶ sealed items ─────────PUT /api/items/:id────▶ SQLite / any KV
     └▶ authKey (Ed25519)  ─▶ signed requests ──────Authorization: FV1 ───▶ verify against registered pubkey

CA: root P-256 key in enclave ──sign TBS (passkey stamp)──▶ X.509 built in browser (@peculiar/x509)
```

## Decisions

| Decision | Why | Rejected |
|---|---|---|
| Derive the vault key from a deterministic enclave signature | Zero stored secrets. Costs 1 signature per unlock. Verified: Turnkey's Ed25519 and P-256 signatures are deterministic. | Turnkey "Managed Secrets" ($0.15 per secret per month): cost grows with item count. Storing a wrapped key: needs a place to keep it. |
| One sub-organization per user, passkey as sole root credential | The app server can never act inside it. Isolation and blast radius are per user. | A single shared org with policies: root/admin mistakes would expose everyone. |
| Server authenticates requests by a key derived from the vault key | No sessions, no passwords, no Turnkey call per request. | Server-side sessions: need a second auth system. |
| Server registers the auth public key once, with a signup claim token | Prevents a stranger who learns a sub-org id from claiming it. | Trust on first use. |
| X.509 built in the browser with a delegated `sign()` | The CA key never enters any process. | Server-side CA: server would need signing power. |
| Optional software intermediate | 1 enclave signature buys unlimited free issuance. Honest trade: the intermediate key is protected by the vault, not by an enclave. | Always sign with root: $0.10 per certificate after the free tier. |
| Per-item versioned ciphertext | Safe multi-device edits (409 on conflict) and horizontal scaling. | One big blob: lost updates, large writes. |

## Data model (what the server can see)

`accounts(sub_org_id, key_address, claim_hash, auth_pub, created_at)`
`items(sub_org_id, id, version, nonce, ct, updated_at)`

Titles, URLs, usernames, certificate subjects, and item types are all inside the ciphertext.

## Failure modes

- Lose all passkeys: vault is unrecoverable (by design). Mitigation: backup passkeys.
- Turnkey unavailable: no unlock or enclave-signed issuance. Open sessions and software-intermediate issuance keep working.
- Enclave signature not deterministic in future: decrypt fails loudly with a clear message. The `masterPayload` carries a `v1` tag so a future `v2` can migrate.
