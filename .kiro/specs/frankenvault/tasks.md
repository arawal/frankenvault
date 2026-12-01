# Frankenvault: tasks

Each task names the requirement it satisfies and the check that proves it.

- [x] 1. Probe Turnkey: sub-org creation, Ed25519 and P-256 signing, determinism (R2.1, R4.1). Proof: scripted probe, both curves deterministic.
- [x] 2. Vault crypto: HKDF split, AES-GCM with item/account AAD, request signing (R2). Proof: property test round-trips arbitrary JSON; tamper, wrong-key and swap tests.
- [x] 3. Password tools: generator, entropy, TOTP, k-anonymity breach check (R3). Proof: RFC 6238 vectors; hash prefix test.
- [x] 4. X.509 with delegated signer: root, leaf, intermediate, SAN, expiry cap (R4). Proof: chain verification tests, wrong-issuer rejection.
- [x] 5. Server: signup, claim, lookup, item CRUD, auth, replay cache, quotas, headers (R1, R2.3, R7). Proof: 11 API tests.
- [x] 6. Browser: enclave adapter (Turnkey + dev), session, UI for vault, CA, settings, signature meter (R2 to R6).
- [x] 7. End-to-end on real Turnkey with a virtual passkey and `openssl verify` (R4.7). Proof: `npm run e2e`.
- [x] 8. Docs: threat model, cost model, architecture, submission write-up.
- [x] 9. Demo video recorded by script so it can be regenerated.
- [ ] 10. Future: CRL/OCSP, team sharing via Turnkey policies and consensus, browser extension, mobile passkeys.
