# ChainRisk × Concordium Trusted Agents

Hackathon submission scaffold. Everything here is incremental on top of the
existing ChainRisk A402 API — the audited Go code is untouched.

## Done (verified)

1. `agent-card.json` — ERC-8004 / CIS-8004 shape.
   - SHA-256 anchor: `ae9ff9cd1de11796a416055d4e83593a21a55060fc393eb56ca835bd8d31b9c7`
   - 2054 bytes.
   - Published at a content-addressed (commit-pinned) URL:
     `https://raw.githubusercontent.com/jnhualu-art/chainrisk-a402/a6330bf16d2eefb3b3f324a56fea1d0864660072/concordium/agent-card.json`
   - Live HTTP 200; re-fetched hash matches the anchor exactly.
2. `tools/card-verify.mjs` — validates the card and recomputes the raw-file hash.
3. `tools/registry.mjs` — MCP client; `status | contract | agents | register:dry-run | verify`.
   - `register:dry-run` produced a sign-ready `CIS-8004.register` payload for
     contract `<12802, 0>` with the exact URL + hash above. Nothing signed, nothing broadcast.
4. `tools/audit.mjs` — hash-chained audit entries with `ch-audit:v1:` memo and
   CCDExplorer / CCDScan links. Tamper detection verified.
5. `tools/x402.mjs` — x402 v2 discovery + 402 challenge at 0.1 CCD, sponsored.
6. `tools/selftest.mjs` — 8/8 passing, no network required.

Run locally (Node 20+, zero dependencies):
```
node tools/card-verify.mjs
node tools/selftest.mjs
node tools/registry.mjs status
```

## You must do (cannot be delegated)

These require your identity / wallet / keys, which are deliberately not in this repo.

1. **Register / sign in** at https://www.encodeclub.com/programmes/concordium-trusted-agents-hackathon
2. **Create a Concordium testnet account** with a mock identity provider, then
   claim free test CCD from the faucet. Copy the Base58 account address.
3. **Sign and submit** the `CIS-8004.register` payload from `register:dry-run`.
   Use your own address as `REGISTRY_SENDER`. Record the returned token id and tx hash.
   Example command after setting `REGISTRY_SENDER` and `CARD_URL`:
   ```
   REGISTRY_SENDER=<your account> CARD_URL=https://raw.githubusercontent.com/jnhualu-art/chainrisk-a402/a6330bf16d2eefb3b3f324a56fea1d0864660072/concordium/agent-card.json node tools/registry.mjs register:dry-run
   ```
4. **Set the same card URL on-chain** via the payload (already included).
5. **Verify** after confirmation: `AGENT_TOKEN_ID=<id> node tools/registry.mjs verify`
   must report `match: true`.
6. **Settle one real sponsored testnet payment** (0.1 CCD) against the risk API
   and put the `ch-audit:v1:` memo in the transfer. Capture the tx hash.
7. **Anchor the audit entry** with a `RegisterData` transaction so the memo is
   independently inspectable on CCDExplorer.
8. **Record the ≤3-minute demo video** showing: card → badge check → 402 challenge →
   sponsored payment → risk report → audit memo on CCDExplorer.

## Deadline

2026-12-09 23:59 UTC = 2026-12-10 07:59 Beijing time.

## Security notes

- No private key, `.env`, or wallet export is included in this directory.
- The card intentionally has an empty `registrations` array and a non-required
  badge extension until the on-chain registration actually exists.
- The Go payment gateway was not modified; its 19 security tests remain valid.
