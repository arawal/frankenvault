---
inclusion: always
---

# Stack and conventions

- TypeScript strict, ESM. Node 24+ (uses built-in `node:sqlite`).
- `src/shared`: pure logic with no DOM or server imports. Everything here needs unit or property tests.
- `src/server`: Hono. Storage behind `Store`. Turnkey behind `Provisioner`. Swap these to scale.
- `src/web`: vanilla TypeScript, Vite. No framework. Keep the bundle small.
- Turnkey calls: `@turnkey/sdk-server` on the server (parent API key), `@turnkey/http` + `@turnkey/webauthn-stamper` in the browser (passkey stamps).
- Tests: Vitest + fast-check. Prefer a property over three examples when the input space is large.
- Before finishing a change run `npm run typecheck && npm test`. Touching the browser/enclave path also needs `npm run e2e`.
- Look up Turnkey API shapes in the Turnkey docs MCP server (`.kiro/settings/mcp.json`) rather than guessing.
