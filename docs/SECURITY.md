# Security: architecture and threat model

## What is secret, and where it lives

| Secret | Lives in | Never in |
|---|---|---|
| CA root private key | Turnkey enclave (P-256) | Browser, server, logs |
| Master signature (vault root secret) | Browser memory during a session. Optional 12 h encrypted cache if the user opts in. | Server, disk (unless opted in) |
| Vault key (AES-256-GCM), request-signing key | Browser memory | Server |
| Passkey private key | The user's authenticator | Everywhere else |
| Items (passwords, notes, leaf keys, certificates) | Server, as ciphertext only | Server, as plaintext |
| Turnkey parent API key | Server environment | Browser, repo |

## Trust boundaries

1. **Browser**: trusted with plaintext while unlocked. XSS here is the main risk. Mitigations: strict CSP (`script-src 'self'`), no `innerHTML`, no third-party scripts, user data rendered through text nodes.
2. **Frankenvault server**: not trusted with secrets. A full server compromise yields ciphertext, public keys, and the ability to delete or withhold data. It cannot decrypt, cannot sign certificates, and cannot impersonate a user because requests are signed by a key only the vault can derive.
3. **Turnkey**: trusted to run enclaves honestly (see Turnkey's [attestation](https://docs.turnkey.com/security/remote-attestation) docs). It only acts on stamps from the user's passkey.

The server's Turnkey API key can create sub-organizations and look them up by credential id. It has no credential inside any sub-organization, so Turnkey rejects any attempt to sign or export with it.

## Threats and responses

| Threat | Response |
|---|---|
| Stolen database | Only ciphertext. Titles, URLs, usernames, cert subjects are inside the ciphertext. |
| Stolen server API key | Attacker can create sub-organizations (cost, spam) and look up ids. Cannot touch existing vaults or CA keys. Rotate the key. Rate limits and the account cap bound the damage. |
| Phished master password | There is no master password. Passkeys are origin-bound. |
| Stranger claims someone else's vault | Registering the request-signing key needs the one-time claim token returned only to the signer at signup, and works once. |
| Replayed or tampered API requests | Each request is Ed25519 signed over method, path, query, timestamp, and body hash. 60 s clock window plus a replay cache. |
| Server swaps ciphertexts between items or users | AES-GCM additional data binds each ciphertext to `account|item id`. Decryption fails. |
| Nonce reuse | Random 96-bit nonces per write. Test samples 500 with no collisions. A key encrypts far fewer than the 2^32 messages where birthday risk matters. |
| Lost update on two devices | Per-item versions. The server answers 409 and the client reloads. |
| Rogue certificate issuance | Needs a passkey approval per root signature. The server cannot ask the enclave. |
| Compromised intermediate | It is a software key inside the vault. Its certificate has `pathLen 0` and can only issue leaves. Revoke by replacing the intermediate; the root stays safe. |
| Shoulder-surfing or clipboard sniffing | Clipboard clears after 30 s. Passwords hidden by default. |
| Idle unattended session | Auto-lock after 5 minutes. |

## Known limits (honest list)

- **Trusted-device cache** (opt-in) trades security for fewer Turnkey signatures. Script running in this origin could use it during the TTL. Off by default. Explicit Lock wipes it.
- **No revocation lists yet.** Use short lifetimes (default 90 days) and replace.
- **Single-user vaults.** Team sharing would use Turnkey policies and consensus; not built.
- **Dependence on deterministic signatures.** Verified for Turnkey's Ed25519 on 2026-12-01 against a live organization. If it ever changes, unlock fails loudly instead of corrupting data.
- **Losing every passkey loses the vault.** Add a backup passkey in Settings.
- **Deleting the stored vault** removes ciphertext but not the Turnkey sub-organization.
- **Root users bypass Turnkey policies.** The passkey holder is the sole root user. Policies matter once teams are added.
- **Rate limiting is in memory**, per process. Use a shared limiter behind a load balancer.

## Production checklist

- Serve over HTTPS only. Set `FV_TRUST_PROXY=1` only behind a proxy that sets `X-Forwarded-For`.
- Use a dedicated Turnkey parent organization. Give the API key only the permission to create sub-organizations (a Turnkey policy can restrict the key to that activity).
- Set `FV_MAX_ACCOUNTS` to match your budget.
- Back up the SQLite file or move `Store` to a managed database.
- Rotate the parent API key on a schedule.
