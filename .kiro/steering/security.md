---
inclusion: always
---

# Security rules for this repository

- Secrets never touch the server. If a change makes the server see a vault key, a plaintext item, or a CA private key, stop and redesign.
- Never log request bodies, signatures, tokens, keys, or credential values. Log only error messages.
- Turnkey credentials come from environment variables or `TURNKEY_CREDENTIALS_DIR`. Never read, print, or commit files named `*.priv`, `*.private`, `*.orgid`, `.env*`.
- Render user data with text nodes (`h()` in `src/web/dom.ts`). `innerHTML` is forbidden.
- Validate every server input with zod before use. Parameterize all SQL.
- Crypto uses WebCrypto and `@noble/*` only. No hand-rolled primitives. Nonces are random 96-bit and never reused with a key.
- Any new endpoint needs: auth, input schema, size limit, a negative test.
- The Content-Security-Policy must stay `script-src 'self'`.
