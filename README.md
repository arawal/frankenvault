# Frankenvault

**A zero-knowledge password vault and a private certificate authority, stitched onto Turnkey secure enclaves.**
Built for Kiroween 2026, category: Frankenstein.

Three things that never belonged together:

| Body part | Donor |
|---|---|
| Brain | A crypto-wallet key service ([Turnkey](https://docs.turnkey.com) enclaves + passkeys) |
| Heart | A password manager (AES-256-GCM vault, TOTP, breach check) |
| Spine | A certificate authority (X.509, root key that cannot be exported by the app) |

The trick: your vault key is **never stored**. On unlock, your passkey asks a Turnkey enclave to sign a fixed message. Ed25519 signatures are deterministic, so the same signature comes back every time. It is split with HKDF into an encryption key and a request-signing key that live in browser memory only. The server holds ciphertext.

```
passkey touch ──▶ Turnkey enclave signs "frankenvault/v1/master/<you>" ──▶ 64 bytes
                                                                             │ HKDF
                                      AES-256-GCM key  ◀──────────────────────┤
                                      request-signing key (Ed25519) ◀─────────┘
```

The same passkey also approves every CA signature. The CA root key is created inside the enclave. Certificates are built in the browser, signed by the enclave, and verified with OpenSSL in the end-to-end test.

## Try it

Requires Node 24+.

```bash
npm install
npm run build

# Dev mode: no Turnkey account needed. Software keys, NOT secure. For looking around.
FV_MODE=dev npm start            # http://127.0.0.1:8787

# Real mode: keys live in Turnkey enclaves
export TURNKEY_ORGANIZATION_ID=...        # parent org
export TURNKEY_API_PUBLIC_KEY=...         # API key that may create sub-organizations
export TURNKEY_API_PRIVATE_KEY=...
export TURNKEY_API_BASE_URL=https://api.turnkey.com   # default
npm start
```

Passkeys need a secure origin: `localhost` or HTTPS. The passkey is bound to the hostname, so a vault created on `localhost` opens only on `localhost`.

Local credentials as files: set `TURNKEY_CREDENTIALS_DIR=/path` with `<name>.priv`, `<name>.pub`, `<name>.orgid` (name defaults to `test1`, override with `TURNKEY_CREDENTIALS_NAME`).

## Use it

1. **Create vault**: pick a name, approve the passkey prompt. Add a backup passkey in Settings.
2. **Passwords**: add logins and notes, generate passwords, see live one-time codes, check breaches (only 5 hash characters leave your browser), copy with a 30 second clipboard wipe.
3. **Certificates**: raise a root CA (two passkey approvals), download the root once and trust it. Issue server or client certificates with SANs. Optionally create a software intermediate (one approval) and issue unlimited certificates for free after that.
4. The header shows enclave signatures used and the estimated charge.

## Tests

```bash
npm run typecheck
npm test            # 26 tests: crypto properties, TOTP vectors, CA chains, API auth and abuse cases
npm run build && npm run e2e   # real Turnkey + virtual passkey + `openssl verify`
```

## Docs

- [Architecture and threat model](docs/SECURITY.md)
- [Cost model](docs/COST.md)
- [Kiro usage write-up and Devpost text](docs/DEVPOST.md)
- Kiro artifacts: [`.kiro/specs`](.kiro/specs/frankenvault), [`.kiro/steering`](.kiro/steering), [`.kiro/hooks`](.kiro/hooks)

### Optional: Turnkey docs MCP for Kiro

Add to `.kiro/settings/mcp.json` so Kiro can search Turnkey's docs while you hack:

```json
{ "mcpServers": { "turnkey-docs": { "url": "https://docs.turnkey.com/mcp" } } }
```

## Deploy

`docker build -t frankenvault . && docker run -p 8787:8787 -e HOST=0.0.0.0 -e FV_TRUST_PROXY=1 --env-file prod.env -v fvdata:/app/data frankenvault`

Put it behind HTTPS. Use a dedicated Turnkey parent organization that holds nothing else. See `docs/SECURITY.md` for the production checklist.

## License

MIT
