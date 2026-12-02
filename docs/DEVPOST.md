# Devpost submission text

**Category:** Frankenstein
**Bonus prizes to tick:** Best Kiro Crew App (if the repo counts as a Kiro Crew app), Social Blitz, Bonus Blog, Best Demo

## Tagline

A zero-knowledge password vault and a private certificate authority, stitched onto Turnkey secure enclaves.

## Inspiration

Developers keep passwords in a spreadsheet and make internal TLS certificates with an OpenSSL command they will never remember. Wallet infrastructure already solved the hard part, holding a key that nobody can read and that signs only for its owner. We stitched that onto the two boring tools everyone needs.

## What it does

- **Vault**: logins, notes, password generator, live one-time codes, breach check that leaks only 5 hash characters, clipboard wipe, auto-lock.
- **Certificate authority**: the root key is created inside a Turnkey enclave. Every signature needs a passkey touch. Issue server or client certificates with SANs, download chains, see days left.
- **Zero knowledge**: the vault key is never stored. A passkey-approved enclave signature is re-derived on each unlock. The server stores ciphertext only.
- **Cost meter**: shows enclave signatures used and the estimated Turnkey charge.

## How we built it

Browser TypeScript with WebCrypto and `@peculiar/x509`, a small Hono server with SQLite, and Turnkey for enclave keys and passkey auth. One user is one Turnkey sub-organization whose only root credential is their passkey, so our server cannot act inside it.

The trick that makes it cheap and keyless: Turnkey's Ed25519 signatures are deterministic, so signing a fixed message gives a reproducible secret that only the passkey holder can request. HKDF turns it into an encryption key and a request-signing key.

The certificate builder takes a `sign()` callback. In production the callback sends the to-be-signed bytes to the enclave. The CA private key never exists in any process we run.

## Challenges

- Turnkey activities return results in nested shapes that differ from the flat SDK types; we confirmed behavior against the live API before designing around it.
- Making X.509 signing asynchronous and external without forking a certificate library.
- Testing passkeys without a human: a virtual WebAuthn authenticator through the Chrome DevTools Protocol lets the end-to-end test run real Turnkey calls and then check the chain with OpenSSL.

## Accomplishments

- Real end-to-end run: sign up, unlock, create CA, issue certificates, verify with OpenSSL, all on a live Turnkey organization.
- 26 automated tests, including property tests for crypto round trips and tamper cases.
- Honest cost model with the free-tier and wallet-cap limits written down.

## What's next

Revocation lists, team vaults using Turnkey policies and consensus, a browser extension, ACME issuance.

## How we used Kiro

(Fill the "Kiro IDE, CLI, Web, Crew?" answer with what you actually used. This submission was built end to end in Kiro Crew.)

- **Kiro Crew**: one agent session took the idea from an empty directory to a recorded submission with almost no human input. Its tools (browser automation, shell, web fetch, file edit) covered the loop: read the contest rules, probe the live Turnkey API, write code, run tests, record the video.
- **Spec-driven development**: `.kiro/specs/frankenvault/` has EARS requirements, a design with rejected alternatives, and a task list where every task names its proof. The probe in task 1 changed the design (determinism of signatures is what makes the keyless vault possible). Compared with vibe coding, the spec kept scope tight in a three-day window.
- **Steering**: `.kiro/steering/security.md` encodes rules the agent must follow: no secrets on the server, no `innerHTML`, schema validation on every endpoint, a negative test for every new endpoint. It decided a few design questions without a human (for example the claim token for first-time key registration).
- **Hooks**: `typecheck-on-save` runs the type checker and tests after edits; `no-secrets-on-write` blocks writing credential material; `security-review` is a manual review pass.
- **Property-based testing**: fast-check proves that any JSON value round-trips through seal and open, and that the password generator always honors its length and character sets. These caught nothing by luck; they define the contract.
- **MCP**: the Turnkey docs MCP server (`https://docs.turnkey.com/mcp`) is the recommended way to look up API shapes. Add it in `.kiro/settings/mcp.json` (see README).
- **Custom agents and Powers**: not used in this build.

## Built with

TypeScript, Vite, Hono, SQLite (`node:sqlite`), Turnkey (`@turnkey/sdk-server`, `@turnkey/http`, `@turnkey/webauthn-stamper`), WebCrypto, `@noble/curves`, `@peculiar/x509`, Playwright, Vitest, fast-check.

## Try it

Live app: https://frankenvault.onrender.com/ (Chrome or Safari; approve the passkey prompt; first load can take 30 seconds)
Repo: https://github.com/arawal/frankenvault
Demo video: https://youtu.be/L3WrlQCBZco
Judges without Turnkey credentials: `FV_MODE=dev npm start` (clearly labelled insecure software keys).
