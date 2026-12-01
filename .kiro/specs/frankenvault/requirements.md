# Frankenvault: requirements

A password vault and a private certificate authority, stitched onto Turnkey secure enclaves.
Users are developers and small teams who want one place for credentials and the internal TLS certificates that protect their services.

## Glossary

- **Enclave**: a Turnkey secure enclave holding a key. Used only through requests stamped by the user's passkey.
- **Sub-organization**: a Turnkey organization owned by one user. Its only root credential is that user's passkey.
- **Vault key**: AES-256-GCM key derived on unlock. Held in memory only.
- **Root CA key**: P-256 key created inside the enclave. It signs certificates and is never exported by this app.

## Requirements (EARS)

### R1 Account creation
1. WHEN a visitor chooses "Create vault", THE system SHALL create a passkey, create a Turnkey sub-organization whose only root user holds that passkey, and register a vault request-signing key.
2. THE server SHALL NOT hold any credential that can sign, export, or read keys inside a user's sub-organization.
3. IF account creation fails after the sub-organization exists, THEN THE system SHALL leave no usable half-registered account.

### R2 Zero-knowledge vault
1. WHEN the user unlocks, THE system SHALL obtain a deterministic Ed25519 signature from the enclave and derive the vault key and request-signing key from it with HKDF.
2. THE system SHALL NOT persist the vault key, the enclave signature, or any plaintext item outside browser memory.
3. THE server SHALL store only ciphertext, nonce, id, version and timestamp for each item.
4. WHEN an item is decrypted, THE system SHALL reject ciphertext that was moved to another item id or another account.
5. WHEN the tab is idle for 5 minutes, THE system SHALL discard all keys and plaintext.

### R3 Passwords
1. THE user SHALL be able to create, read, update, delete, search and copy logins and notes.
2. THE system SHALL generate passwords with a uniform, bias-free random source.
3. THE system SHALL compute one-time codes (RFC 6238) from a stored secret.
4. WHEN the user asks for a breach check, THE system SHALL send only the first 5 characters of the SHA-1 hash to the breach service.
5. WHEN a secret is copied, THE system SHALL clear the clipboard after 30 seconds.

### R4 Certificate authority
1. WHEN the user raises a CA, THE system SHALL create the root key inside the enclave and sign a self-signed root certificate with it.
2. WHEN the user issues a certificate, THE system SHALL generate the leaf key in the browser, sign the certificate with the chosen issuer, and store certificate and key encrypted in the vault.
3. THE system SHALL cap a leaf's validity at its issuer's expiry.
4. THE user SHALL be able to create a software intermediate, signed by the enclave root, to issue later certificates with no enclave signature.
5. THE user SHALL be able to download root certificate, leaf certificate, full chain, and private key.
6. THE system SHALL show days left for each certificate and flag those expiring within 30 days.
7. Every certificate SHALL verify against the root with a third-party verifier (OpenSSL).

### R5 Cost transparency
1. THE system SHALL show how many enclave signatures the session has used and the estimated charge after the free tier.

### R6 Recovery
1. THE user SHALL be able to add additional passkeys that unlock the same vault.

### R7 Operability and abuse resistance
1. THE server SHALL rate limit signups and lookups per client address and cap total accounts, items per account, and item size.
2. THE server SHALL reject replayed or stale signed requests.
3. THE server SHALL send a strict Content-Security-Policy and never cache API responses.
4. WHERE no Turnkey credentials are configured, THE system SHALL offer a clearly labelled dev mode.
