# Cost model

Prices from [turnkey.com/pricing](https://www.turnkey.com/pricing), read 2026-12-01. Check for changes before you rely on them.

| Plan | Per signature | Free | Wallet cap |
|---|---|---|---|
| Pay as you go | $0.10 | 25 per month (whole organization) | 1,000 |
| Pro | $0.05 (+$99 per month) | none listed | 2,000 |
| Enterprise | from $0.0015 | custom | unlimited |

## What costs money in Frankenvault

| Action | Enclave signatures |
|---|---|
| Create account | 0 (sub-organization and wallet creation, not a signature) |
| First unlock after signup | 1 |
| Unlock | 1 (0 on a trusted device within 12 h) |
| Add passwords, notes, read, search, edit | 0 |
| Raise root CA | 1 (the key creation is not a signature) |
| Issue certificate signed by root | 1 |
| Create software intermediate | 1 |
| Issue certificate signed by intermediate | 0 |
| Add a backup passkey | 0 |

The app shows the running count and the estimated charge in the header.

## Examples (pay as you go, $0.10 per signature after 25 free per month)

| Scenario | Signatures per month | Turnkey bill |
|---|---|---|
| Solo user, 2 unlocks per day, 5 certificates via intermediate | about 61 | about $3.60 |
| Same, trusted device on | about 2 | $0 |
| Team of 10 on Pro, trusted device off, 1 unlock per day each | 300 | $99 + $15 |
| 10,000 users on Enterprise at $0.0015, 1 unlock per day | 300,000 | about $450 |

At scale the unlock signature dominates. The levers, in order of effect: the Enterprise rate, the trusted-device cache, longer sessions (idle timeout is a constant in `src/web/main.ts`). Certificate issuance cost is controlled by the intermediate.

**Wallet cap.** Each user holds one wallet account, so the pay-as-you-go cap of 1,000 wallets limits you to roughly 1,000 users before Pro or Enterprise. Moving the derivation key to a plain Turnkey private key instead of a wallet account is a possible change; confirm how private keys are counted first.

## Cost to build

- Turnkey: about 25 enclave signatures on a preprod organization across probes and end-to-end runs. Effectively free.
- Software: all open source, no paid services. The breach check uses a free public API.
- Time: one agent session with Kiro Crew, from empty directory to tested, documented, recorded submission.

## Cost to run (non-Turnkey)

One small container, one SQLite file. A 512 MB instance is enough for thousands of users because the server stores a few kilobytes of ciphertext per item and does no cryptography beyond one Ed25519 verification per request. Moving `Store` to DynamoDB makes it stateless and horizontally scalable.
