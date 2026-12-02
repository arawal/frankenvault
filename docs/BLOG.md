# I stitched a password manager and a certificate authority onto a crypto wallet's enclave

*Written for the Kiroween 2026 hackathon (Frankenstein category). Built with Kiro Crew.*

Every team has two chores nobody loves: keeping passwords somewhere safer than a spreadsheet, and making internal TLS certificates without remembering the OpenSSL incantation. They look unrelated. Both come down to the same thing: a secret that must sign or decrypt only for its owner.

That is exactly what a wallet infrastructure company sells. [Turnkey](https://docs.turnkey.com) keeps keys in secure enclaves and releases a signature only for a request stamped by the owner's passkey. So I asked: what if the "wallet" is a vault?

## The keyless vault

A normal vault derives its key from a master password. Frankenvault has none. To unlock, your passkey asks an enclave to sign a fixed string. Ed25519 signatures are deterministic, so you get the same 64 bytes every time, and only you can ask. HKDF splits them into an AES key and a request-signing key. Both live in browser memory. The server stores ciphertext.

I checked determinism against the live API before designing anything else. If it had failed, the whole idea would have been dead in ten minutes. It held for Ed25519 and for P-256 ECDSA.

## The certificate authority

The root key is a P-256 key created inside the enclave. The certificate builder takes a `sign()` callback; in production that callback sends the to-be-signed bytes to Turnkey. Each root signature needs a passkey touch, so the server cannot issue certificates even if it is fully compromised.

Signatures cost money, so I added a software intermediate: one enclave signature buys unlimited free issuance, with the honest trade that the intermediate key is protected by the vault instead of an enclave.

## Testing passkeys with no human

A virtual WebAuthn authenticator driven over the Chrome DevTools Protocol lets Playwright create a vault, unlock it, raise a CA, and issue certificates against real Turnkey. The test then asks OpenSSL to verify the chains. Independent verification is the point: my own code agreeing with itself proves nothing.

## What Kiro did

Kiro Crew ran the loop: it read the contest rules, probed the API, wrote a spec, built the code, ran tests, and recorded the demo. The spec and steering files in `.kiro/` kept it on a security-first path. See the repo for the details and the cost model, including where Turnkey's free tier and wallet cap bite.

## Links

- Demo video (2 minutes, no audio): https://youtu.be/L3WrlQCBZco
- Try it live: https://frankenvault.onrender.com/ (first load can take about 30 seconds on the free plan)
- Source, MIT licensed: https://github.com/arawal/frankenvault
- Cost model and threat model: `docs/COST.md` and `docs/SECURITY.md` in the repo
