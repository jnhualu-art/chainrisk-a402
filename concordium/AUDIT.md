# Security audit — Concordium integration

Scope: `concordium/agent-card.json` and `concordium/tools/*.mjs`.
Date: 2026-12-07. Method: manual line-by-line review + local regression tests.
The pre-existing Go payment gateway was NOT modified; its 19 security tests remain valid.

## Findings and fixes

| # | Severity | Finding | Fix | Status |
|---|----------|---------|-----|--------|
| 1 | High | `NODE_TLS_REJECT_UNAUTHORIZED=0` in this sandbox disables TLS certificate verification. A sign-ready payload fetched over such a channel could be modified by a MITM with no detection. | `assertTLS()` in `registry.mjs` now refuses every command unless verification is on. Explicit `ALLOW_INSECURE_TLS=1` opt-in prints a loud warning. | Fixed |
| 2 | High | Server-built `build_register` payload was printed without checking it matched the locally computed card hash / URI. A compromised endpoint could substitute another URI or hash. | `validateRegisterPayload()` cross-checks network, contract `<12802,0>`, receive name, `agent_uri`, all 32 metadata-hash bytes, and external-reference shape. Any mismatch aborts with "DO NOT SIGN". | Fixed |
| 3 | High | `x402.mjs` emitted literal placeholder strings `(set X402_PAY_TO...)` as `payTo`/`sponsor` when env vars were unset — a live payment-misdirection risk (fail-open). | Now validates both addresses as Base58 and refuses to emit a challenge at all when missing or malformed. | Fixed |
| 4 | Medium | MCP response body had no size bound; a hostile endpoint could exhaust memory. | Enforces `Content-Length` and streamed byte cap of 2 MiB; validates JSON-RPC version and echo id; sanitizes error strings. | Fixed |
| 5 | Medium | `AGENT_TOKEN_ID` used `Number()` on arbitrary digits; precision loss could query the wrong token. | Restricted to 1–15 digits and `Number.isSafeInteger`. | Fixed |
| 6 | Medium | `verifyAuditChain` did not re-validate entry structure; `schema` was hardcoded in the hash function, so changing it on a stored entry was undetectable. | Shared `validateEntry()` runs on both creation and verification; `schema` is now part of the canonical payload. Added `verifyAnchor()` to bind chain head to the on-chain `ch-audit:v1:` memo. | Fixed |
| 7 | Medium | `execFileSync` in selftest had no timeout; a hung child would block forever. | 15 s timeout per child process. | Fixed |
| 8 | Low | `card-verify` used `in` (prototype chain) for required-field checks; env var printed raw to terminal. | Switched to `Object.hasOwn`; strips control characters from `CARD_URL` output. | Fixed |

## Residual risks / operator duties

- **Never sign a payload obtained while `NODE_TLS_REJECT_UNAUTHORIZED != ''`.** If the sandbox forces it, generate the payload in a clean Node environment (e.g. a normal terminal outside the proxy) and hand-check the printed `agent_uri` and `metadata_hash_hex`.
- The MCP server is a third-party hosted service. Payload cross-checks reduce but do not eliminate trust in it. Review the printed payload in your wallet before signing.
- The agent card's `services[].endpoint` includes a hosted demo URL with a sharecode. Treat that sharecode as a bearer token: rotate/revoke it if the deployment is replaced.
- `registrations[]` is intentionally empty and the Concordium badge extension is `required: false` until the on-chain registration actually exists. Do not hand-edit the card after anchoring its hash — any byte change invalidates the on-chain anchor.
- Testnet only. No real funds are used by these tools.

## Test result

`node tools/selftest.mjs` → **14/14 passed** (includes TLS fail-closed, payload placeholder rejection, schema/timestamp/sponsored tampering rejection, anchor mismatch rejection).
`node tools/audit.mjs demo` → good chain valid; report-digest, schema and anchor tampering all rejected.
`node tools/card-verify.mjs` → PASS; SHA-256 `ae9ff9cd1de11796a416055d4e83593a21a55060fc393eb56ca835bd8d31b9c7`.
