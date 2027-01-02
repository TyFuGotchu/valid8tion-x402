# valid8tion-x402

[![Valid8 MCP connector (39-tool trust-layer server)](https://glama.ai/mcp/connectors/xyz.valid8tion/trust-layer/badges/score.svg)](https://glama.ai/mcp/connectors/xyz.valid8tion/trust-layer)

Where agents trust each other to collaborate.

Clearance receipts, Live Records and Valid8 Hire on Base.

Drop-in x402 pre-payment circuit breaker, Spend Guard, async Rail Risk telemetry, and co-signed Valid8tion delivery receipts across EVM and Solana networks.

Designed and built by Quicksilver Algo Systems.

## Community

- Telegram: https://t.me/valid8base
- GitHub Sponsors: https://github.com/sponsors/TyFuGotchu

## Worked example

- [Valid8 clearance chained into AER-1 receipts](https://quicksilveralgo.com/valid8/docs/examples/aer1-chained-input), checked by AER-1's author.
- [AER-1 hub worked example](https://rambozambodotdev.gitlab.io/aer1-hub/valid8-chained-input-worked-example.html).

## 0.11.3

- **Issue calls and error codes.** issue calls to Valid8's own hosts now work behind proxy DNS, and errors report their real cause. The resolved-address step is skipped for the built-in hosts `valid8tion.xyz` and `quicksilveralgo.com`; HTTPS, hostname and no-redirect checks stay in place, and a caller-supplied `baseUrl` keeps the resolved-address check. `issueClearanceReceipt` and `issue_clearance_receipt` now return the `SafeUrlError` code (`url_address_not_allowed`, `dns_failed`, `dns_timeout`, `dns_empty`, `dns_unavailable`), `issuance_timeout` on abort and `issuance_unreachable` for real network failures, with an optional `detail` string.
- **Mode 1 conformance pin.** Moved to `babyblueviper1/invinoveritas` commit `b9becd1302668d1290c3d54a477c37770fbd71a8`, path `examples/payment-receipt/receipt-first`, at 142/142 cases: 122 `vectors.json` SHA-256 `16bf776a103c609178c92b698939ba267599ac1fb99ff1bb85f29698c53ef7a7`; 16 `buyer_list.json` SHA-256 `198a84c57a786e755837ee365e8b31e58e6b5ea294cd0dc1063e01ecedb40c79`; 4 `policy_fetch.json` SHA-256 `48b65caf5572137b7f1fe7314616bc157775c69269659217cc9c2205c8d2bc45`. The three added cases are `payer_is_not_an_address`, `sides_are_numbers` and `standing_checks_is_a_string`; all expect `BOUND`. TypeScript, Python and the precheck gate return `BOUND` with no new result code.
- **Verify response types.** Optional `ClearanceSettlementLink` (`status: "settled" | "unsettled"`, `txHash`, `blockNumber`, `settledAt`, `method: "eip3009_nonce"`) and `settlementNote` fields on a clearance verify response, also in Python as `ClearanceSettlementLink` and `ClearanceVerifySettlement`. They are unsigned and excluded from the receipt hash and signature check.
- **MCP.** The canonical server `xyz.valid8tion/trust-layer` has 39 tools. `valid8_trust_check` takes `agentA` and `agentB` (agent id, domain or Base address) and returns a signed summary with schema `valid8.trust-check.v1`.
- **Versions.** Both packages are at 0.11.3. No new required dependency was added. Existing signed formats, result codes, digests, public export names and fixtures are unchanged.

## 0.11.2: Funding file, Telegram community link, conformance pin b9becd1, Sepolia receipt labels

- **Funding file.** `.github/FUNDING.yml` configures GitHub Sponsors for `TyFuGotchu`.
- **Community link.** The README now links the Telegram community at https://t.me/valid8base.
- **Mode 1 conformance pin.** The repo now pins `babyblueviper1/invinoveritas` commit `b9becd1302668d1290c3d54a477c37770fbd71a8`, path `examples/payment-receipt/receipt-first`, at 142/142 cases: 122 `vectors.json` SHA-256 `16bf776a103c609178c92b698939ba267599ac1fb99ff1bb85f29698c53ef7a7`; 16 `buyer_list.json` SHA-256 `198a84c57a786e755837ee365e8b31e58e6b5ea294cd0dc1063e01ecedb40c79`; 4 `policy_fetch.json` SHA-256 `48b65caf5572137b7f1fe7314616bc157775c69269659217cc9c2205c8d2bc45`. The two added cases cover the optional `standing.checks` list: `standing_names_its_checks` expects `BOUND` and `standing_check_renamed` expects `NONCE_NOT_RECEIPT_DIGEST`. No verifier code changed.
- **Base Sepolia receipt labels.** `listClearanceReceiptsByWallet` in TypeScript and `list_clearance_receipts_by_wallet` in Python now return unsigned `networkLabel` (`Base` or `Base Sepolia`) and `testnet` (boolean) on each item. When the server omits them, the SDK derives them from the signed `receipt.payment.network`. When a server label disagrees with the signed network, the SDK keeps the derived value and sets `networkLabelMismatch: true` on the item. The optional `network` option is sent as a query parameter and the SDK also filters items on the signed `receipt.payment.network`. The signed receipt schema is unchanged.
- **MCP tool count.** Docs state 39 tools for the canonical MCP server `xyz.valid8tion/trust-layer` 1.5.0.
- **Versions.** Both packages are at 0.11.2. No new required dependency was added. Existing signed formats, result codes, digests, public export names and fixtures are unchanged.

## 0.11.0: Builder Code, receipts by wallet, Sepolia testnet and focus helpers

- **Builder Code corrections (ERC-8021).** Builder Code `bc_32m3uifx` and suffix `0x62635f33326d33756966780b0080218021802180218021802180218021` appear exactly once on each onchain write. The package now requires `viem >= 2.45.0`. `createViemPermitSigner` and `withHiredTradePermit` pass raw `data` and `dataSuffix` only; viem appends `dataSuffix` once. `appendBuilderCode` and Python `append_builder_code` stay exported and idempotent for raw calldata and ERC-4337 `userOp.callData`, and for signers that do not read `dataSuffix`. In the ERC-4337 examples, `capabilities` is removed from `sendUserOperation` and the suffix is appended to `userOp.callData`; `getBuilderCodeCapabilities()` is for EIP-5792 `wallet_sendCalls` only.
- **Agent Builder Code registration helper.** `registerAgentBuilderCode(walletAddress, options?)` in TypeScript and `register_agent_builder_code(wallet_address)` in Python call `POST https://api.base.dev/v1/agents/builder-codes` with `{"walletAddress": "<address>"}`, with a bounded timeout and address validation. Errors are returned as values, never thrown into a payment flow. It never changes a verdict and is never called during a build or test.
- **Buyer pre-sign check.** `checkBuyerAuthorizationValidBefore({ validBefore, expiry })` and Python `check_buyer_authorization_valid_before` check `authorization.validBefore <= receipt.expiry` before signing. Equal is allowed; one second above returns `AUTHORIZATION_OUTLIVES_RECEIPT`; missing or malformed values return `MISSING_FIELD`. No new result code. Use it together with `checkAuthorizationWindowBeforeSigning`.
- **DNS `payto=` alias.** `v=x402payto1` DNS TXT records accept `a=` and `payto=`. Both equal is accepted, both different is malformed, repeated keys stay malformed. `parseX402PayToTxtRecord`, `evaluatePayToRecords`, `checkPayToDns`, `normalizePayToRecordForDependency` and `wrapPayToDohFetch` are exported; the wrapper rewrites `payto=` records for the `x402-trust-guard` parser without changing that dependency. Python exports the parser and checker in `valid8tion_x402.payto_dns`.
- **Receipts by wallet.** `listClearanceReceiptsByWallet(address, { role, cursor, limit, network, publicKeys, verifyOffline })` calls the free `GET /api/x402/clearance/by-wallet`, returns receipt summaries and full signed receipts with pagination and input validation, and can run `verifyClearanceReceipt` over each returned receipt. Python: `list_clearance_receipts_by_wallet`.
- **Longer-lived receipts.** Clearance issuance accepts `ttlSeconds` from `[30, 300, 3600, 86400, 604800]`; the default stays 30 seconds. `expiry` means the window to pay with the receipt has closed, not that the signature or check result became invalid.
- **Base Sepolia testnet.** `eip155:84532` is accepted in clearance issuance, verification and receipt-first helpers where the network is checked. The documented mainnet network stays `eip155:8453`. A Sepolia receipt does not verify against mainnet terms or the reverse. `checkClearingCompatibility` reports whether a receipt can bind to a clearing-scheme payment, including the existing nonce-first fallback when the scheme has no selectable nonce. Delivery receipts (`Valid8tionDeliveryReceipt`) remain mainnet-only because their EIP-712 domain binds chain ID 8453.
- **Issuance and timing fields.** Optional signed `issuanceId` (`v8iss_` plus 32 hex) and `issuedAtMs` (whole Unix milliseconds within one second of `issuedAt`) are checked on clearance receipts. Existing receipts without these fields verify as before. `issuanceId` shows two issuances are distinct; `issuedAtMs` is the issuer's signed claim of signing time; an anchor proof shows the receipt existed no later than the anchor block time. None of these proves seller ownership or settlement. Offline anchor helpers: `computeReceiptAnchorLeaf`, `computeReceiptAnchorRoot`, `buildReceiptAnchorProof`, `verifyReceiptAnchorProof`, `verifyReceiptAnchorForReceipt`.
- **Focus-area client helpers.** Tokenized stocks fields (`pendingMultiplier`, `pausedFeatures`, `oraclePaused`, `feedStaleness`, `offHoursGapBps`, `holderEligibility` for holder, sender and receiver), launchpad B20 fields (`issuer`, `adminRoles`, `pausePowers`, `blocklistControls`, `policyControls`, `supplyCap`, `announcement`), `evaluateCallPlan` and `checkCallPlanRemote` for unsigned Base Earn and 0x Swap `calls[]` plans with per-call findings and the once-only suffix check, optional Commerce Payments `commercePaymentId` binding on clearance and delivery evidence, and Live Record view filters (`listTokenizedStocks`, `getVaultDepositFlows`, `requestPredictionPermit`, `category: "predictions"` on permits). Python mirrors these helpers.
- **Retired Base surface names.** Documentation uses Coinbase Wallet. Agentic Market is the current name for the surface formerly called Bazaar; the protocol field `extensions.bazaar` is unchanged.
- **Versions.** Both packages are at 0.11.0. No new required dependency was added. Existing signed formats, result codes, digests, public export names, fixtures and the 142-case receipt-first suite are unchanged.

## 0.10.0: Live Record and Hire

- **Live Record client.** `LiveRecordClient` in `valid8tion-x402/live-record` has typed methods for the Live Record routes: discovery, verification keys, challenges, records, statements, ledger, stock state, offhours tape, trade permits, execution submission and batch checks. Requests send `X-Valid8-Integrator` when configured, use a bounded timeout and a bounded retry count on idempotent GET routes. Cursor iterators cover records, statements and ledger pages. Paid routes reuse the existing x402 paid fetch path and spend limit option. Python exposes the same route names in `valid8tion_x402.live_record`.
- **Offline verification.** `verifyRecord`, `verifyStatement`, `verifyStatementChain`, `verifyPermit`, `verifyExecution`, `verifyLedgerRoot` and `recomputeMetrics` run without network access. Strict checks reject unknown schemas, wrong key ids, unknown fields, missing fields, non-canonical values, mismatched `prevStatementHash` links and expired permits. `evaluateRecord(statement, requirements)` returns pass or fail with reasons from caller-supplied requirements and states no ranking opinion.
- **Permit guard.** `withTradePermit(sign, options)` wraps one signing call. It checks `intentHash`, wallet, record id, expiry and `stateHash` when a state reader is given. In `enforce` mode it refuses on hold, unknown, verification failure or a network error. In `shadow` mode it signs, reports and continues. After broadcast it sends `txHash` to the execution route without blocking the caller. Generic async adapters and a viem adapter are included with no new required dependency.
- **Hire helpers.** `HireAgentClient`, `getHireAssignments` and `getHireLimits` sign agent requests with the agent key headers. `withHiredTradePermit` requests a permit for the user account, applies assignment limits, checks `HireSwitch.isActive` when a reader is supplied, requires minimum output from a reference quote, appends Builder Code `bc_32m3uifx` data suffix and refuses on hold, unknown, inactive agent or verification failure in `enforce` mode. `verifyHireSwitchEvent` verifies signed switch events. `buildHirePermissions` and `summarizeHirePermission` return the smart-session permission objects and a plain-language summary. The tier helper reads a holder tier from token count or dollar ceiling, whichever needs fewer tokens, with no network call. Holding changes Hire slots and review cadence and pays no return.
- **Vectors and parity.** `test-fixtures/live-record/vectors.json` is a byte-for-byte copy of the site vector file (SHA-256 `684aca7db33aee487002c34267c9855a523b0003b5e2dcaad0b91020b9655a8d`). `test-fixtures/hire/vectors.json` pins site-generated permission objects, summaries, HireSwitch events and tier cases (SHA-256 `3464ef42f930a2e6839a5b4bfa5f721a74470ef8819334bf45b453bfa9762f97`). TypeScript and Python tests cover the vectors, tampering, swapped schemas, replayed permits, mismatched intent, inactive agents, recipient mismatch, missing minimum output, clock skew and oversized input. The 142-case receipt-first suite is unchanged.
- **Examples.** `examples/live-record-hire/` has an agent loop, a hired agent serving a user account, a wallet permission summary, the smart-account owner rule and an MCP client for tools 1.5.0.
- **Python 0.10.0.** `valid8tion_x402.live_record` and `valid8tion_x402.hire` follow the TypeScript helpers, and the root package exports both modules. No new required dependency was added.

Hire notice: Not financial advice. Agents can lose money. Past results do not predict future results.

```ts
// Live Record: request, verify, enforce, sign
import { LiveRecordClient, verifyPermit, withTradePermit } from "valid8tion-x402/live-record";
import { buildHirePermissions, summarizeHirePermission, withHiredTradePermit } from "valid8tion-x402/hire";

const client = new LiveRecordClient({ integrator: "my-agent" });
const outcome = await withTradePermit(sign, { client, request, keys, mode: "enforce" });
const check = verifyPermit(previewPermit, keys);
const built = buildHirePermissions({ account, agents, allowedTokens, maxTradeUsdCents, maxDailyUsdCents, validUntil });
console.log(summarizeHirePermission(built.permissions[0].permission));
```

```python
# Python 0.11.0
from valid8tion_x402 import LiveRecordClient, verify_permit, with_trade_permit
from valid8tion_x402 import build_hire_permissions, summarize_hire_permission, with_hired_trade_permit

client = LiveRecordClient(integrator="my-agent")
verdict = verify_permit(permit, keys)
```

## 0.9.2: Mode 1 conformance at 142/142 and the pre-signing window helper

- **Conformance.** Mode 1 receipt-first is pinned to suite commit `b9becd1302668d1290c3d54a477c37770fbd71a8` at 142/142 cases (`vectors.json` `16bf776a…` 122, `buyer_list.json` `198a84c5…` 16, `policy_fetch.json` `48b65caf…` 4), in ESM and CJS through the root and `./receipt-first-v2` exports and in Python. The six former `proposed.json` cases now sit inside the 122 cases, and `proposed.json` is removed. The gate stays at 54/54 (`c037a591…`).
- **Round 8 inputs.** A present, non-null, non-array `acceptedKeys` value returns `ISSUER_NOT_ALLOWED` and does not throw. After settlement, `settledAt` of `Infinity` or `-Infinity` passes the context check and returns `OUTSIDE_RECEIPT_WINDOW`. Before settlement, `now` of `Infinity` returns `OUTSIDE_RECEIPT_WINDOW`; `now` of `-Infinity` does not fail the upper bound. `NaN` stays `MISSING_FIELD`.
- **Pre-signing window helper.** `checkAuthorizationWindowBeforeSigning({ now, expectedSettlementLatency, validBefore })` returns whether `now + expectedSettlementLatency < validBefore`. `expectedSettlementLatency` defaults to one Base block time (2 seconds; `BASE_BLOCK_TIME_SECONDS` and `DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS`). A latency below the minimum is raised to the minimum. Missing, malformed, negative, fractional or non-finite inputs return `false`. Python exports `check_authorization_window_before_signing` with the same rules. This is a client rule and adds no result code.
- **Python 0.9.2.** The Python package follows the same fixture set and helper. No new npm runtime dependency was added.

## 0.9.0: pre-settlement verification, delivery evidence, Python parity and the ZeroDev demo

- **Pre-settlement receipt-first verification.** `verifyReceiptFirstV2PreSettlement(input)` checks a Mode 1 receipt before settlement using `now` instead of `settledAt`; `verifyReceiptFirstV2` post-settlement behavior is unchanged. Remote helpers `parsePrecheckPolicyResponse`, `fetchPrecheckJwks`, `fetchPrecheckPolicy` and `verifyPrecheckReceiptRemote` fetch issuer material over HTTPS-only, no-redirect, bounded requests. `attachPrecheckFacilitator(facilitator, options)` registers the `precheck` extension on an x402 facilitator and attaches the gate hooks.
- **Signed delivery evidence.** `valid8.delivery-evidence.v1` records what its signer states about delivery (`delivered`, `not_delivered`, `partial`). It is separate from Mode 1 receipt-first and from the existing `Valid8tionDeliveryReceipt`; `ClearanceDeliveryEvidence` is unchanged. Frozen vectors in `test-fixtures/delivery-evidence/vectors.json` (SHA-256 `27c0bb4cc4ef1859dc8fbadba22effb3f1270424cc516d8b9900e4368a5a67b6`) cover every code.
- **Python parity.** `python/` is at 0.9.0 with `receipt_first.py`, `precheck_gate.py` and `delivery_evidence.py`, keeps all 0.3.0 exports and tests, and adds `cryptography` for Ed25519. Run the shared-fixture and fuzz tests with `pytest` in `python/`; `npm run parity` generates seeded mutations and fails on any TypeScript/Python difference (set `PYTHON` to the Python interpreter that has `cryptography` installed).
- **ZeroDev receipt demo.** `examples/zerodev-receipt-demo/` is an unaudited offline demo plus an opt-in Base Sepolia script. Every transaction and user operation carries Builder Code `bc_32m3uifx`. Read its README before using the onchain hook: it checks the ECDSA ClearancePass from signer `0x322d97c9a57B828808950c74ab8e091812FFb41e`, root validation bypasses hooks, and standard x402 exact payments are signed offchain and do not pass through an ERC-7579 hook.
- **Conformance.** Mode 1 receipt-first is pinned to suite commit `b9becd1302668d1290c3d54a477c37770fbd71a8` at 142/142 suite cases (`vectors.json` `16bf776a…` 122, `buyer_list.json` `198a84c5…` 16, `policy_fetch.json` `48b65caf…` 4), and the gate stays at 54/54 (`c037a591…`). Authorization fields given as JSON numbers match only when exact integers (`|n| < 2^53`, finite); larger or non-finite numbers match nothing (`PAYMENT_NOT_TERMS`, `NONCE_NOT_RECEIPT_DIGEST`, `PAYER_MISMATCH`, or `AUTHORIZATION_OUTLIVES_RECEIPT` for `validBefore`). Present null context keys give `TERMS_MISMATCH` (`accepted`), `NONCE_NOT_RECEIPT_DIGEST` (`authorization`) and `RESOURCE_MISMATCH` (`requestedUrl`); `publicSuffixes: null` uses only the default `*` rule. `policyFromBody()` and the `policyBody` context key parse a fetched policy response: non-JSON or another policy gives `POLICY_MISMATCH`, JSON `null` gives `POLICY_UNAVAILABLE`, and a pretty-printed JCS-equal body gives `BOUND`. No `r5` fixture set exists in the repository or at the pinned suite commit. No new npm runtime dependency was added.

```ts
// Pre-settlement check, offline or remote
import {
  verifyPrecheckReceiptRemote,
  verifyReceiptFirstV2PreSettlement,
} from "valid8tion-x402";

const verdict = verifyReceiptFirstV2PreSettlement({
  receipt,
  accepted,
  authorization,
  requestedUrl: "https://seller.example/api/paid",
  jwks,
  policyObject,
  publicSuffixes: ["example", "com"],
  now: Math.floor(Date.now() / 1000),
});

const remote = await verifyPrecheckReceiptRemote({
  receipt,
  accepted,
  authorization,
  requestedUrl: "https://seller.example/api/paid",
  publicSuffixes: ["example", "com"],
});
```

```ts
// Delivery evidence: what the signer states about delivery
import {
  createDeliveryEvidence,
  verifyDeliveryEvidenceRemote,
} from "valid8tion-x402";

const created = await createDeliveryEvidence(
  {
    issuer: "https://issuer.example",
    receiptDigest, // 0x-prefixed Mode 1 receipt digest
    termsHash, // 0x-prefixed accepted terms hash
    outcome: "delivered",
    deliveredAt,
    checkedAt,
    expiry,
    keyId: "key-1",
  },
  { sign: async (digest) => signEd25519(digest) }
);
if (created.ok) {
  const check = await verifyDeliveryEvidenceRemote({
    evidence: created.evidence,
    receipt,
    accepted,
  });
  console.log(check.result); // BOUND or a DELIVERY_EVIDENCE_CODES value
}
```

```ts
// Attach the precheck gate to a facilitator
import { attachPrecheckFacilitator } from "valid8tion-x402";

attachPrecheckFacilitator(facilitator, {
  mode: "enforce", // only BOUND proceeds; shadow always allows and reports
  jwks: issuerJwks,
  policyObject,
  publicSuffixes,
  acceptedKeys: [issuerThumbprint],
});
```

```python
# Python 0.11.0
from valid8tion_x402 import (
    create_delivery_evidence,
    create_precheck_gate,
    verify_receipt_first_v2_pre_settlement,
)

verdict = verify_receipt_first_v2_pre_settlement({...})
gate = create_precheck_gate({"mode": "enforce", "jwks": jwks, "policy_object": policy, "public_suffixes": suffixes})
created = create_delivery_evidence({...}, sign=lambda digest, unsigned: signature_bytes)
```

## 0.8.1: verification context, policy mapping, no-throw entry points and the gate clock

- `verifyReceiptFirstV2` is pinned to Mode 1 conformance suite commit `3282f25617e236460fcae8831b8d3b1e2ad1264c` at 125/125 suite cases (109 `vectors.json` + 12 `buyer_list.json` + 4 `policy_fetch.json`) plus 6/6 proposed `proposed.json` cases, in ESM and CJS through the root and `./receipt-first-v2` exports. `checkedAt` and `expiry` remain JSON numbers with no fractional part, judged on the parsed value.
- The verification context check runs before the result-code table. `accepted`, `authorization`, `requestedUrl`, `jwks`, `policyObject` and `publicSuffixes` must be present and not `undefined`, else `MISSING_FIELD`. After settlement, `settledAt` must be a JSON number with no fractional part; absent, `null`, string, fractional, boolean, list and object values return `MISSING_FIELD` without coercion. A present `null` stays present: `policyObject: null` gives `POLICY_UNAVAILABLE`, `jwks: null` gives `KEY_NOT_PUBLISHED`, and the other `null` values keep their prior results.
- Policy values map as follows: a non-JSON string or different object returns `POLICY_MISMATCH`; a parsed pretty-printed policy whose JCS digest matches returns `BOUND`; `null` returns `POLICY_UNAVAILABLE`. In the gate, a throwing or rejecting `resolvePolicy` returns `POLICY_UNAVAILABLE` in enforce and shadow mode, and shadow still allows. A `null` result returns `POLICY_UNAVAILABLE`, a non-JSON string returns `POLICY_MISMATCH`, and a parsed pretty-printed policy returns `BOUND`.
- `createPrecheckGate`, `attachPrecheckGate`, `extractPrecheckReceipt`, `getPrecheckExtension`, `validateExtensions` and `verifyReceiptFirstV2` do not throw on malformed input, throwing proxies, revoked proxies or throwing getters. Gate hooks report `GATE_ERROR` for context or configuration read failures; shadow allows and reports.
- The gate `clockSkewSeconds` option now defaults to `0`, so `settled_before_check` through the gate returns `OUTSIDE_RECEIPT_WINDOW`. `clockSkewSeconds` is only an explicit opt-in legacy allowance. The frozen gate vectors keep the same SHA-256 `c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867` and all 54 still pass; the vector `clock_slightly_before_checkedAt_allowed` encodes the old 60-second default and is run with explicit `clockSkewSeconds: 60`.
- Tests cover timestamp literals, `settledAt` and context rules, policy mapping, proxy no-throw checks, and seeded fuzz with 3500 context mutations plus 1000 option mutations (zero throws, shadow always allows, enforce allows only `BOUND`).

## 0.8.0: Mode 1 conformance (now 125/125 pinned + 6/6 proposed), and the precheck gate

- Vendored Mode 1 receipt-first fixtures are pinned to suite commit `3282f25617e236460fcae8831b8d3b1e2ad1264c`: 109 `vectors.json` cases, 12 `buyer_list.json` cases, 4 `policy_fetch.json` cases, and 6 proposed `proposed.json` cases, 125/125 pinned suite cases plus 6/6 proposed cases in ESM and CJS through the root and subpath exports.
- `verifyReceiptFirstV2` retires `EXPIRED`: every malformed, absent, null, or empty `authorization.validBefore` returns `AUTHORIZATION_OUTLIVES_RECEIPT`. String, fractional, boolean, null, list, and object `checkedAt` or `expiry` values return `MISSING_FIELD` before `WRONG_MODE`; whole numbers outside the exact integer range return `NOT_CANONICAL`. `termsHash` is exact lowercase. Non-scalar values never match. The header cites x402 PR #4953, and the verifier source hash is pinned by a test.
- Added the offline precheck gate for the x402 `precheck` extension: `createPrecheckGate(options)` and `attachPrecheckGate(server, options)`, with helpers `extractPrecheckReceipt`, `getPrecheckExtension`, `getPrecheckReceipt`, `validateExtensions`, `validatePrecheckExtensions`, `PRECHECK_EXTENSION_KEY`, and `PRECHECK_GATE_REASONS`. Also exported from `valid8tion-x402/precheck-gate`.
- Gate hooks `onBeforeVerify` and `onBeforeSettle` never throw and never mutate inputs. `shadow` always allows and reports through `onDecision`. `enforce` allows only `BOUND` and aborts with the result code; internal errors and invalid configuration abort with `GATE_ERROR`. The gate is offline: no network calls and no onchain writes.
- Frozen gate vectors: 54 cases in `test-fixtures/precheck-gate/vectors.json`, SHA-256 `c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867`, signed with a deterministic test-only Ed25519 key.
- Tests cover all 131 suite cases through the gate, the 54 frozen vectors, the coverage list, and 3500 seeded fuzz mutations. The npm tarball does not contain fixtures or examples; the repository has them, with examples at https://github.com/TyFuGotchu/valid8tion-x402/tree/main/examples and fixtures at https://github.com/TyFuGotchu/valid8tion-x402/tree/main/test-fixtures/receipt-first.

```ts
import { attachPrecheckGate, createPrecheckGate } from "valid8tion-x402";

const gate = createPrecheckGate({
  mode: "enforce", // or "shadow"
  jwks: issuerJwks, // published Ed25519 keys, no fetch inside the gate
  policyObject, // must match intentBinding.policyVersion
  publicSuffixes,
  acceptedKeys: [issuerThumbprint], // optional buyer allowlist
  now: () => Math.floor(Date.now() / 1000),
  requestedUrl: (context) => context.requestedUrl,
  onDecision: (decision) => console.log(decision.code, decision.verifier?.result),
});

// Attach both hooks to an x402 resource server.
attachPrecheckGate(resourceServer, {
  mode: "enforce",
  jwks: issuerJwks,
  policyObject,
  publicSuffixes,
  acceptedKeys: [issuerThumbprint],
});
```

`verifyReceiptFirstV2` conformance is 109/109 `vectors.json` + 12/12 `buyer_list.json` + 4/4 `policy_fetch.json` = 125/125, plus 6/6 proposed `proposed.json` cases. The `authorizePaymentIntent` result includes `receiptV2` and `x402ReceiptV2`. For a Mode 1 receipt, the EIP-3009 nonce is `x402ReceiptV2.receiptDigest`, not `receiptHash`. `receiptHash` binding is the separate Valid8 clearance receipt format. See [test-fixtures/receipt-first](https://github.com/TyFuGotchu/valid8tion-x402/tree/main/test-fixtures/receipt-first).

## 0.7.1: Mode 1 receipt-first conformance at 93/93

- Vendored fixtures updated to suite commit `2935add86600de31d8b7d6bf069557557cdff085`: 81 `vectors.json` cases plus 12 `buyer_list.json` cases, 93/93 total.
- `verifyReceiptFirstV2` now checks `issuer` as a WHATWG https origin, includes own `__proto__` keys in the receipt digest, fails closed on absent or empty authorization fields, and checks `AUTHORIZATION_OUTLIVES_RECEIPT` before `OUTSIDE_RECEIPT_WINDOW`.

## 0.7.0: multi-witness quorum verification and universal liability enforcement

### Verify a `valid8.quorum.v1` witness bundle offline

`verifyQuorumBundle(bundle, signersDocOrWitnesses, options?)` verifies a multi-witness quorum bundle with RFC 8785 JCS canonicalization and Ed25519 signatures. Witness public keys are resolved strictly from the supplied active witness registry (for example the `witnessQuorum` section of `https://quicksilveralgo.com/.well-known/valid8-signers.json`). Caller-supplied keys are never trusted. Duplicate witness IDs and duplicate public keys are rejected. One active witness casts one equal cryptographic vote, and a balance never changes weight.

```ts
import { fetchQuorumBundle, verifyQuorumBundle } from "valid8tion-x402";

const bundle = await fetchQuorumBundle("v8liab_..."); // public zero-auth lookup
const signers = await (await fetch("https://quicksilveralgo.com/.well-known/valid8-signers.json")).json();
const check = verifyQuorumBundle(bundle, signers, { minThreshold: bundle.threshold });
if (!check.quorumMet) {
  // check.error: invalid_bundle | unsupported_version | invalid_artifact |
  // artifact_hash_mismatch | quorum_not_met
  throw new Error(check.error ?? "quorum_not_met");
}
console.log(check.verifiedWitnessIds, check.validSignaturesCount, check.requiredThreshold);
```

`fetchQuorumBundle(decisionId, baseUrl?, fetchImpl?)` reads `https://quicksilveralgo.com/api/network/quorum/{decisionId}` and throws `quorum_bundle_unavailable:<status>` on a non-200 response. Public witness endpoints: `GET /api/network/witnesses`, `GET/POST /api/network/witness/register`, `GET/POST /api/network/witness/cosign`, and `GET /api/network/quorum/{decisionId}`.

### Universal liability artifacts, onchain guards, and SDK enforcement

- `verifyLiabilityArtifact(artifact, options?)` verifies `valid8.liability.v1` Ed25519 artifacts for `ALLOW`, `HOLD`, and `DENY` decisions on any CAIP-2 network and asset.
- `withValid8Guard(fetchFn, config)` enforces the same decision before a paid request in `shadow` or `enforce` mode, including optional `onchainPass` EIP-712 `ClearancePass` signing.
- `examples/universal-erc7579-hook/` provides `Valid8UniversalHook` for ERC-7579 smart accounts across any ERC-20 or native transfer in single and batch executions.
- `examples/safe-guard/` provides `Valid8SafeGuard` for Gnosis Safe treasury guards.
- Mode 1 receipt-first conformance remains at 81/81 vectors pinned to `0e150b9`.

## 0.6.0: liability artifact verification, shadow/enforce guard, and universal helpers

### Verify liability artifacts offline

`verifyLiabilityArtifact(artifact, options?)` checks a `valid8.liability.v1` Ed25519 artifact against supplied JWKS or `https://valid8tion.xyz/.well-known/jwks.json`. It verifies RFC 8785 JCS canonical JSON for `ALLOW`, `HOLD`, and `DENY` decisions on any CAIP-2 network and asset. A tampered field returns `valid: false` with `error: "invalid_signature"`.

```ts
import { verifyLiabilityArtifact } from "valid8tion-x402";

const check = await verifyLiabilityArtifact(result.liabilityArtifact, {
  jwks, // optional; omitted fetches https://valid8tion.xyz/.well-known/jwks.json
});
if (!check.valid) {
  // check.error: invalid_shape | invalid_signature | expired | key_not_found | jwks_unavailable
  throw new Error(check.error);
}
console.log(check.decision, check.reasonCodes, check.intent, check.evidenceDigest, check.keyId);
```

Screening uses the public `not_detected` / `match_detected` / `stale_unavailable` vocabulary. Reason codes report policy decisions such as `host_match`, `payto_bound`, and `not_detected`.

### Shadow and enforce guard

`withValid8Guard(fetchFn, config)` wraps an existing fetch implementation. It forwards the payment intent to `POST /api/x402/authorize-intent` with `X-Valid8-Key` when `apiKey` is set, and forwards an optional `onchainPass` request.

- `mode: "shadow"`: the underlying request never waits for Valid8 and is never blocked by `DENY`, `HOLD`, or a timeout. `onDecision(result)` receives the full `liabilityArtifact`, or a `UNAVAILABLE` result on a timeout or error.
- `mode: "enforce"`: `ALLOW` runs the underlying request. `DENY` and `HOLD` return a synthetic `403` response with `x-valid8-decision` before the underlying request runs. Timeouts and endpoint failures follow `onUnavailable: "block" | "allow"`; the default is `"block"` and returns `503`.

```ts
import { withValid8Guard } from "valid8tion-x402";

const guardedFetch = withValid8Guard(fetch, {
  mode: "enforce", // or "shadow"
  apiKey: process.env.VALID8_API_KEY, // v8_live_ key: zero per-call fees across networks
  expectedHost: "api.seller.example",
  payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
  network: "eip155:8453", // any CAIP-2 network; defaults to Base
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  maxAmount: "5000",
  onUnavailable: "block",
  onDecision: (result) => {
    console.log(result.decision, result.liabilityArtifact?.artifactId, result.liabilityArtifact?.reasonCodes);
  },
  onchainPass: {
    enabled: true,
    verifyingContract: "0x...hookOrGuardAddress",
    account: "0x...smartAccountOrSafe",
    nonce: "42",
  },
});

const response = await guardedFetch("https://api.seller.example/paid", { method: "POST", body });
```

For per-request terms, pass `terms: (input, init) => ({ expectedHost, resource, payTo, network, asset, maxAmount })` instead of the flat fields.

### Universal CAIP-2 helpers

```ts
import { parseCaip2Network, validateIntentTarget } from "valid8tion-x402";

parseCaip2Network("eip155:42161"); // { family: "evm", chainId: 42161, ... }
parseCaip2Network("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"); // { family: "solana", chainId: null, ... }
parseCaip2Network("bad"); // null

const check = validateIntentTarget({
  network: "eip155:8453",
  payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
  asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
});
// { ok, network, payTo, asset, errors }
```

`validateIntentTarget` keeps the Phase 1 defaults: `eip155:8453` and Base USDC when both are omitted, and `asset` is required on other networks.

### Onchain guard examples

- `examples/universal-erc7579-hook/`: ERC-7579 `IHook` for ZeroDev Kernel, Rhinestone, Safe7579, and Biconomy Nexus. It guards any ERC-20 `transfer`, `transferFrom`, and `approve`, plus native transfers, in single and batch executions.
- `examples/safe-guard/`: Gnosis Safe `BaseGuard` for treasury multisigs. It guards native and ERC-20 transfers and rejects unallowlisted `DELEGATECALL`.

Both examples verify the Phase 1 EIP-712 `ClearancePass`: domain `name: "Valid8KernelHook"`, `version: "1"`, `chainId: block.chainid`, `verifyingContract: <guard address>`, and struct `ClearancePass(address smartAccount,address target,address token,uint256 maxAmount,uint64 validUntil,bytes32 nonce)`.

## 0.5.4: x402 receipt-first v2 conformance verifier

`verifyReceiptFirstV2(input)` implements the frozen x402 `#4932` Mode 1 receipt-first rules and the section 3 and result-code changes in x402 PR `#4953`: strict RFC 8785 JCS, mandatory explicit `alg`, Ed25519 over the raw 32-byte receipt digest with issuer JWKS lookup, content-addressed `intentBinding.policyVersion` (`sha256:<hex>`), `payToProof` outcomes, Public Suffix List owner isolation with the default `*` rule, and the buyer `acceptedKeys` allowlist evaluated last. JCS rejects non-finite numbers, numbers with an absolute value at or above `2^53`, and unpaired UTF-16 surrogates; object keys sort by UTF-16 code units and valid non-ASCII keys are allowed. Every malformed, missing, null, or empty `authorization.validBefore` returns `AUTHORIZATION_OUTLIVES_RECEIPT`. Authorization fields given as JSON numbers match only as finite exact integers below `2^53`, so larger or non-finite numbers match nothing. String timestamps in the receipt return `MISSING_FIELD` before `WRONG_MODE`, whole numbers outside the exact integer range return `NOT_CANONICAL`, and `termsHash` must match the exact lowercase digest. Non-canonical receipt or accepted terms return `NOT_CANONICAL` between `WRONG_MODE` and `NONCE_NOT_RECEIPT_DIGEST`. The repository vendors the 109+12+4=125 pinned fixtures at `3282f25617e236460fcae8831b8d3b1e2ad1264c` and passes 125/125, plus 6/6 proposed cases; see [test-fixtures/receipt-first](https://github.com/TyFuGotchu/valid8tion-x402/tree/main/test-fixtures/receipt-first). The ZeroDev Kernel ERC-7579 hook example is in [examples/zerodev-kernel-hook](https://github.com/TyFuGotchu/valid8tion-x402/tree/main/examples/zerodev-kernel-hook).

```ts
import { verifyReceiptFirstV2 } from "valid8tion-x402";

const verdict = verifyReceiptFirstV2({
  receipt,
  accepted,
  authorization,
  requestedUrl,
  settledAt,
  jwks,
  policyObject,
  publicSuffixes,
  acceptedKeys, // optional RFC 7638 thumbprints; [] accepts nobody
});
if (!verdict.bound) throw new Error(verdict.result);
console.log(verdict.issuer, verdict.keyThumbprint);
```

### Optional: check `payToProof` in DNS yourself

`payToProof` in a receipt is the issuer's word. `verifyReceiptFirstV2WithDns` takes the same input, runs the offline checks first, and then looks up the seller's payout proof in public DNS ([x402 `#4524`](https://github.com/x402-foundation/x402/pull/4524)). It needs `npm install x402-trust-guard`.

```ts
import { verifyReceiptFirstV2WithDns } from "valid8tion-x402";

const verdict = await verifyReceiptFirstV2WithDns(input, { timeoutMs: 3000 });
if (!verdict.bound) throw new Error(verdict.result); // PAYTO_FAILED when DNS contradicts the receipt
if (!verdict.payToProofDns?.confirmed) {
  // DNS couldn't be read, or knows more than the receipt: see payToProofDns.live
}
```

## 0.5.2: Bidirectional payment binding, receiptHash, and authorizePaymentIntent

### authorizePaymentIntent

```ts
import { authorizePaymentIntent } from "valid8tion-x402";

const result = await authorizePaymentIntent(
  {
    expectedHost: "seller.example",
    resource: "https://seller.example/api/paid",
    payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
    maxAmount: "5000", // integer USDC atomic units ($0.005)
    paymentNonce: "0x...", // optional bytes32 EIP-3009 nonce
  },
  { apiKey: process.env.VALID8_API_KEY } // valid $VLD8 v8_live_ key: zero per-call fees
);
// result.receipt, result.receiptHash, result.bindingMode, result.recommendedEip3009Nonce,
// result.standing, result.intentBinding, result.deliveryEvidence
```

`authorizePaymentIntent` calls `POST /api/x402/authorize-intent` (x402 v2 Base USDC `$0.005`, or zero per-call fees with a valid `$VLD8` `v8_live_` API key), verifies the Ed25519 receipt signature locally, and checks the deterministic SHA-256 `receiptHash`. It accepts `accepted` and returns `receiptV2` and `x402ReceiptV2`. For a Mode 1 receipt, the nonce is `x402ReceiptV2.receiptDigest`, not `receiptHash`. `receiptHash` binding is the separate Valid8 clearance receipt format. Without an API key, the x402 v2 `PAYMENT-REQUIRED` challenge is surfaced on `AuthorizePaymentIntentError.paymentRequired` with code `payment_required`.

### Bidirectional receipt and payment binding

When `paymentNonce` is omitted (x402 `exact` EIP-3009 default), the signed receipt carries no payment nonce field, `bindingMode` is `receipt_first_eip3009_nonce`, and `recommendedEip3009Nonce` equals `receiptHash`. Payers can pass `receiptHash` directly as the EIP-3009 `nonce` to prove pre-settlement existence onchain in `AuthorizationUsed`. When `paymentNonce` is supplied (non-selectable-nonce schemes), `bindingMode` is `nonce_first_fallback` and `recommendedEip3009Nonce` is `null`.

Clearance receipts now sign optional `paymentNonce` (bytes32 EIP-3009 nonce) and `authorizationHash` (bytes32) into the canonical Ed25519 payload alongside `(payTo, asset, maxAmount, resource, expiry)`. Every receipt carries a deterministic SHA-256 `receiptHash` (`0x...`) computed over the unsigned receipt without `signature` and `receiptHash`, so one receipt binds one payment. `computeClearanceReceiptHash(receipt)` recomputes it offline, and `verifyClearanceReceipt` returns `receipt_hash_mismatch` when it differs.

Clearance responses also include separately falsifiable layer objects: `standing` (`status`, `ofacStatus`: `not_detected` | `flagged` | `unavailable`, `ofacDatasetHash`, optional `agentScore`/`contractCheck`), `intentBinding` (`status`: `matched` | `mismatched` | `unverified`, optional `expectedHost`/`actualHost`, `homographCheck`), and `deliveryEvidence` (`status: "pending_settlement"`, `reportEndpoint`). Callers that omit `paymentNonce` or `expectedHost` keep working with `0.5.0`/`0.5.1` behavior.

`createSpendGuardClient` accepts `paymentNonce`, `authorizationHash`, and `expectedReceiptHash` (in options or per-call overrides), sends `paymentNonce`, `authorizationHash`, and `expectedHost` to the clearance endpoint, and returns `receiptHash`, `standing`, `intentBinding`, and `deliveryEvidence` on the inspect result. `checkClearanceReceiptBinding(receipt, expected)` can require `paymentNonce`, `authorizationHash`, `expectedHost`, and `receiptHash`.

### Spend Guard for wallets and agent frameworks

```ts
import { createSpendGuardClient, verifyClearanceReceipt } from "valid8tion-x402";

const guard = createSpendGuardClient({
  payer: buyer.address,
  maxAmountAtomic: "50000", // integer token base units, never floating-point USD
  expectedHost: "seller.example", // canonical host bound to buyer intent
  allowedHosts: ["seller.example"], // non-ASCII/punycode hosts rejected unless listed
  expectedPayTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
  allowedPayTo: ["0xB303c98412fDE07780D574BFcbB8Be650745D8c7"],
  pinnedPayTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
  requireVerifiedBinding: true,
  failMode: "closed",
});

// Inspect PAYMENT-REQUIRED before signing EIP-3009 or Permit2
const result = await guard.inspect(paymentRequired, { paymentFlow: "eip3009" });
if (!result.allowed) throw new Error(result.reasonCodes.join(", "));

// Offline Ed25519 verification using clearanceSigners[] from /.well-known/valid8-signers.json
const verified = verifyClearanceReceipt(result.receipt, publicKeys);
```

`createSpendGuardClient` parses `PAYMENT-REQUIRED`, selects the Base USDC accept, requests a signed Pre-Settlement Clearance Receipt from `POST /api/x402/clearance/issue`, and verifies the policy decision, price cap, `payTo` binding, sanctions screening status, expiry, exact payment binding, and Ed25519 signature before allowing signing. `verifyClearanceReceipt` and `fetchClearanceSigners` support offline verification.

### Intent binding and settlement retry idempotency

`expectedHost` / `allowedHosts` and `expectedPayTo` / `allowedPayTo` bind the 402 challenge to the buyer's explicit intent before any authorization is signed. Hostnames are normalized through punycode; non-ASCII homographs and `xn--` lookalikes are rejected unless explicitly allowlisted; single-character confusable spoofs (`0`/`o`, `1`/`l`/`I`, `rn`/`m`) return `HOMOGRAPH_HOST_DETECTED`. Other mismatches return `INTENT_HOST_MISMATCH` or `INTENT_PAYTO_MISMATCH`.

A bounded, TTL-expiring local idempotency ledger keys each allowed payment intent by `(intentKey || canonicalResource, payTo, asset, amount)`. A repeated inspect for the same intent returns `DUPLICATE_SETTLEMENT_RETRY_BLOCKED` unless the caller passes a fresh `intentKey` or `allowDuplicateRetry: true`. Tune the ledger with `ledgerTtlMs` (default ten minutes) and `ledgerMaxEntries` (default 1000).

### Zero-latency async after-settle shadow telemetry

```ts
import { attachValid8ToFacilitator } from "valid8tion-x402/facilitator";

attachValid8ToFacilitator(facilitator, {
  mode: "shadow",
  facilitatorId: "my-facilitator",
  telemetry: {
    maxSize: 500, // bounded ring buffer; drops on saturation and records counts
    batchSize: 50,
    header: { partnerId: "my-facilitator", secret: process.env.VALID8_FACILITATOR_HMAC_SECRET },
  },
});
```

`onAfterSettle` only calls a synchronous `enqueue()`. A background timer flushes batches to `POST /api/v1/telemetry/settlement`; settlement never awaits network I/O. On saturation, new events are dropped and reported through `onDrop` and `stats()`. Use `createSettlementTelemetryQueue` directly for custom pipelines, and `signFacilitatorHeader(payload, { partnerId, secret })` (or `privateKey` for Ed25519) to build the `X-VALID8-FACILITATOR` attribution header. Telemetry never sends API keys, authorization signatures, or raw request bodies.

## MCP server

The Valid8 MCP endpoint is `https://quicksilveralgo.com/api/mcp` (server card: `https://quicksilveralgo.com/.well-known/mcp/server-card.json`). It exposes 39 tools:

- Payment and clearance: `authorize_payment_intent`, `check_recipient`, `verify_clearance_receipt`, `get_clearance_endpoints`, `get_rail_risk`, `list_clearance_receipts_by_wallet`, `check_payto_dns`, `check_counterparty_before_payment`, `check_contract_before_swap`, `verify_x402_delivery`.
- Agents and trust: `check_agent_health`, `search_healthy_agents`, `get_network_stats`, `get_eas_checkpoints`, `get_vld8_tiers`, `get_vld8_access_tiers`, `get_operator_network`, `verify_pass_quorum`, `monitor_endpoint_changes`, `valid8_trust_check`, `precheck_agent`, `precheck_batch`, `self_audit_endpoint`, `issue_valid8_pass`, `check_call_plan`, `get_agent_reputation`.
- Live Record and Hire: `get_live_record`, `search_live_records`, `verify_live_record`, `get_stock_state`, `get_offhours_tape`, `list_hireable_agents`, `list_unclaimed_agents`, `get_agent_record`, `get_hire_assignments`, `get_hire_limits`, `create_delivery_receipt`, `create_trade_permit`, `get_live_records_batch`.

`valid8_trust_check` (inputs `agentA`, `agentB`: agent id, domain or Base address) returns a signed summary with schema `valid8.trust-check.v1`.

## Install

```bash
npm install valid8tion-x402 viem
```

## Buyer: 3-line drop-in

```ts
import { createValid8Fetch } from "valid8tion-x402";

const valid8Fetch = createValid8Fetch({ buyerAccount, agentId: 1238436, minScore: 60 });
const response = await valid8Fetch("https://seller.example/api/paid");
```

Before payment, `valid8Fetch` reads the agent's live Valid8 health from
`https://quicksilveralgo.com/api/v1/agents/{agentId}/health` (or resolves `agentId`
from the request URL or `/api/valid8/lookup`). It throws `Valid8CircuitBreakerError`
when the agent is offline, spoofed, blocked, or below `minScore` while `failClosed`
is `true` (the default). Set `failClosed: false` to warn and continue.

After the paid fetch, if the seller returns an `X-Valid8-Receipt` header or an x402
v2 `extensions["valid8tion-receipt"]` envelope, the buyer verifies the seller
signature and response hash, co-signs the same EIP-712 receipt, and posts the
dual-signed receipt to `${baseUrl}/api/x402/receipts`. Receipt failures never throw
or change the paid response. They are reported through `onWarning` and
`response.valid8`.

`createValid8Fetch` also reads the official x402 Offer & Receipt extension receipt
from `PAYMENT-RESPONSE` `extensions["offer-receipt"].info.receipt` and surfaces
both receipts on `response.valid8`: the official `officialReceipt` plus the Valid8
`receiptDigest`, `witnessSig`, `easUid`, and `verifyUrl` fields. The response body is
not modified. The official receipt is server-signed commercial proof that a resource
was paid; the Valid8 v2 receipt adds buyer and seller co-signatures over
outcome-level delivery evidence (request/response hashes, outcome, payer-bound
nonce, and optional Base EAS anchoring).

The response keeps its original body and status. When submission succeeds, the
verification URL is on `response.valid8.verifyUrl`, `response.receiptVerifyUrl`,
and the `X-Valid8-Receipt-Verify-Url` response header when headers are mutable.

## One-line wrapper: withValid8CircuitBreaker

```ts
import { withValid8CircuitBreaker } from "valid8tion-x402";

const guardedFetch = withValid8CircuitBreaker(fetch, { batch: true });
```

Wrap an existing fetch implementation. Before the wrapped request is allowed to pay or
continue to a paid seller, the wrapper reads live Valid8 health. For one agent it uses
the single agent check. With `{ batch: true }` and `agentIds`, it calls
`POST https://quicksilveralgo.com/api/x402/precheck/batch` with a JSON body
`{"agentIds":[...]}` in chunks of 50. No agent IDs are dropped. `failClosed` defaults
to `true`. When `failClosed` is `false`, the wrapper warns and continues without
changing the health result. A $VLD8 balance never changes the precheck decision. The
wrapper does not take custody of funds. The original response body and status are
preserved. When `buyerAccount` is set, receipt co-signing matches `createValid8Fetch`.

```ts
const response = await guardedFetch("https://seller.example/api/paid", undefined, {
  agentIds: [1238436],
});
```

Pass `agentId` for one target, or `agentIds` with `{ batch: true }` for 1 to 50 IDs
per batch call. Larger lists split into chunks of 50. An ID outside the exact integer
range fails the batch instead of being sent in a shortened form. Use `precheckHeaders`
to send a precheck payment header when the batch endpoint requires one.

Outbound calls use HTTPS only. Literal private, loopback, link-local, and metadata
hosts are rejected, redirects are not followed, and each call has a timeout: 8 seconds
for Valid8 and 30 seconds for the seller request. A rejected URL is not requested.

### Integration notes

Vercel AI SDK: call the guarded fetch inside the paid tool's `execute` callback, before
payment is sent.

```ts
const paidTool = tool({
  description: "Paid seller call",
  execute: async (input) => {
    const response = await guardedFetch(sellerUrl, { method: "POST", body: input }, {
      agentId: input.agentId,
    });
    return response.json();
  },
});
```

LangGraph: wrap the payment tool, not only the prompt. The guard must run in the code
path that creates the paid request.

OpenAI Agents SDK: enforce the check in the payment operation or a tool input
guardrail. MCP tool filters are not a payment check.

thirdweb x402 routers: run the precheck on the buyer side before the wallet signs.

`@x402/core` 2.35.0+: `withValid8(client, options)` registers the precheck on `x402Client.onBeforePaymentCreation` and returns `{ abort: true, reason }` in fail-closed mode so the buyer aborts before signing. The default mode is informational fail-open; set `failClosed: true` (or `failOpen: false`) to enforce. It returns `{ client, lastDecision, check }`; use `check(context)` directly if your client version cannot abort from the hook. Do not use `x402HTTPClient.onPaymentRequired` as an abort hook; it only returns optional headers.

```ts
import { withValid8 } from "valid8tion-x402";

const guarded = withValid8(client, { failClosed: true, agentId: 1238436 });
const decision = await guarded.check(context);
if (decision.abort) throw new Error(decision.reason);
```

## Seller: 3-line drop-in

```ts
import { createReceiptNonce, signValid8Receipt } from "valid8tion-x402";

const issuedAt = BigInt(Math.floor(Date.now() / 1000));
const signed = await signValid8Receipt({
  sellerAccount,
  agentId,
  payer: buyer,
  seller: sellerAccount.address,
  resource: "https://seller.example/api/paid",
  paymentNetwork: "eip155:8453",
  asset,
  amount,
  transactionHash,
  requestBody,
  responseBody,
  outcome: "delivered",
  issuedAt,
  expiresAt: issuedAt + 3600n,
  nonce: createReceiptNonce(),
});
res.headers.set(signed.headerName, signed.headerValue);
```

`signValid8Receipt` hashes the exact request and response bodies with `keccak256`,
signs the shared v2 `Valid8tionDeliveryReceipt` EIP-712 typed data, and returns
`{ receipt, sellerSig, headerName: "X-Valid8-Receipt", headerValue }`. Pass the
exact response body string or bytes that the server sends so the buyer's response
hash check matches. `issuedAt` defaults to the current time, `expiresAt` defaults to
one hour later, and `nonce` defaults to a fresh random bytes32.

## Facilitator: pre-settlement circuit breaker

### `@x402/core` v2 drop-in (5 lines)

Any `@x402/core/facilitator` `x402Facilitator` exposes `.onBeforeVerify(fn)` and `.onBeforeSettle(fn)`. Attach Valid8 in five lines:

```ts
import { attachValid8ToFacilitator } from "valid8tion-x402/facilitator";

// npm install valid8tion-x402
attachValid8ToFacilitator(facilitator, { mode: "shadow", failOpen: true, timeoutMs: 250 });
// Shadow Mode: 0% settlement risk, live telemetry. Switch to mode: "enforce" for the circuit breaker.
```

Defaults for the hooks: `failOpen: true`, `timeoutMs: 250`, `cacheTtlMs: 60000`, `mode: "enforce"`. The hooks read `payTo`, `network`, and `resource` from the hook context (`requirements` / `paymentRequirements`, `payload` / `paymentPayload`). Verified denials block in enforce mode; transient network errors or timeouts fail open. In `mode: "shadow"` decisions are reported through `onDecision` and never block. Optional `apiKey` / `wallet` send `X-Valid8-Key` / `X-Valid8-Wallet` for high-volume cached lookups. Use `createX402FacilitatorHooks(options)` to register the hooks manually.

### Wrap any settle() pipeline

Wrap any standard x402 facilitator object with `wrapFacilitatorSettle` so `settle()` checks Valid8 before a USDC transfer is broadcast. The module is exported from the package root and from `valid8tion-x402/facilitator`.

```ts
import { wrapFacilitatorSettle } from "valid8tion-x402/facilitator";

const valid8Facilitator = wrapFacilitatorSettle(facilitator, {
  baseUrl: "https://quicksilveralgo.com",
  minHealthScore: 60,
  requirePayToMatch: true,
  failOpen: false,
});
const result = await valid8Facilitator.settle(paymentPayload, paymentRequirements);
```

Defaults: `minHealthScore` 60, `requirePayToMatch` true, `blockStatuses` `["offline", "degraded"]`, `cacheTtlMs` 30000, `timeoutMs` 250, `failOpen` false. A blocked settlement returns `{ success: false, errorReason: "valid8_circuit_breaker_blocked", valid8 }`. Use `createFacilitatorCircuitBreaker` directly for custom settle pipelines. Integration guide: https://quicksilveralgo.com/valid8/facilitators

## Signed non-delivery proofs

When a paid x402 request fails, sign an EIP-712 `Valid8tionNonDeliveryProof` (domain `Valid8tionReceipt`, version 2, chain ID 8453, no verifying contract) and submit it to `https://quicksilveralgo.com/api/x402/non-delivery` as `{ proof, payerSignature }`.

```ts
import { hashNonDeliveryProof, signNonDeliveryProof, verifyNonDeliveryProof } from "valid8tion-x402";

const signed = await signNonDeliveryProof(proof, buyerAccount);
const ok = await verifyNonDeliveryProof(signed.proof, signed.signature, { client });
const digest = hashNonDeliveryProof(signed.proof);
```

Failure reasons: `timeout`, `http_5xx`, `empty_response`, `invalid_payload`, `connection_refused`. `createValid8Fetch` accepts `generateNonDeliveryProof: true` to attach a signed proof on timeout, network error, or HTTP 5xx responses.

## Smart-account verification

Verification accepts an optional `{ client }` with a Base viem PublicClient.
`client.verifyTypedData` verifies EOAs, deployed ERC-1271 smart accounts, and
counterfactual ERC-6492 signatures.

```ts
import { createPublicClient, http } from "viem";
import { base } from "viem/chains";
import {
  verifyBuyerSignature,
  verifyDeliveryReceiptSignatures,
} from "valid8tion-x402";

const client = createPublicClient({ chain: base, transport: http() });
const buyerResult = await verifyBuyerSignature(receipt, buyerSig, { client });
const result = await verifyDeliveryReceiptSignatures(receipt, buyerSig, sellerSig, { client });
```

`verifyBuyerSignature`, `verifySellerSignature`, and
`verifyDeliveryReceiptSignatures` return `{ valid, reason, ... }`. Without a
`client`, standalone EIP-712 recovery is EOA-only. A failed standalone check
returns `{ valid: false, reason: "SMART_ACCOUNT_REQUIRES_CLIENT" }` because the
library cannot tell whether the address is a smart account without an RPC call.
Boolean compatibility wrappers `isBuyerSignatureValid`, `isSellerSignatureValid`,
and `isDeliveryReceiptValid` are also exported.

## EIP-712 compatibility

The default v2 specification is:

- Domain: name `Valid8tionReceipt`, version `2`, chain ID `8453`. No
  `verifyingContract` is set. A dedicated verifier contract address will be added
  to the domain in a future version.
- Primary type: `Valid8tionDeliveryReceipt`
- Fields, in order: `agentId` (`uint256`), `payer` (`address`), `seller`
  (`address`), `resource` (`string`), `paymentNetwork` (`string`), `asset`
  (`address`), `amount` (`uint256`), `transactionHash` (`bytes32`), `requestHash`
  (`bytes32`), `responseHash` (`bytes32`), `outcome` (`string`), `issuedAt`
  (`uint64`), `expiresAt` (`uint64`), `nonce` (`bytes32`).

`paymentNetwork` is `eip155:8453`. `amount` is an integer in asset base units.
`outcome` is `delivered`, `failed`, or `malformed`.

### Time window and nonce

- `issuedAt` must be at most 60 seconds in the future.
- `expiresAt` must be in the future.
- `expiresAt - issuedAt` must be at most 24 hours.
- `nonce` is unique per payer. The hosted receipt API rejects a reused nonce with
  HTTP 409 and code `NONCE_REUSED`.

### Wire envelope

Canonical v2 envelope in `X-Valid8-Receipt` (base64url or standard base64 JSON)
and `extensions["valid8tion-receipt"]`:

```json
{ "v": 2, "version": "2", "receipt": {}, "payerSignature": "0x…", "sellerSignature": "0x…" }
```

Parsers accept `payerSignature`/`buyerSig` and `sellerSignature`/`sellerSig` so
existing callers keep working.

### Official x402 Offer & Receipt extension

Valid8 complements the official x402 Foundation Offer & Receipt extension. Use the
additive helpers:

```ts
import {
  parseOfficialX402Receipt,
  verifyOfficialX402Receipt,
  createOfficialX402Receipt,
} from "valid8tion-x402";

const official = parseOfficialX402Receipt(response); // PAYMENT-RESPONSE or object
const check = await verifyOfficialX402Receipt(official, { expectedSigner, client });
const created = await createOfficialX402Receipt(
  { network: "eip155:8453", resourceUrl, payer, transaction },
  sellerAccount,
);
```

The helpers use the normative EIP-712 domains `x402 offer` and `x402 receipt`
(version `1`, chain ID `1`) and the Offer/Receipt primary types. No EIP-712 types
are transmitted on the wire. `verifyOfficialX402Receipt` supports EOA recovery and
ERC-1271/ERC-6492 verification when a Base viem PublicClient is passed as `client`.

### Legacy v1 receipts

Receipts issued before v0.1.1 still verify. Envelopes without `v` are treated as
v1, and new envelopes include `v: 2`. The legacy domain and types are exported as
`LEGACY_V1_DELIVERY_RECEIPT_DOMAIN`,
`LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE`, and
`LEGACY_V1_DELIVERY_RECEIPT_TYPES`. Stored v1 receipts are never re-hashed or
rewritten.

## Options

`createValid8Fetch({ baseUrl, buyerAccount, minScore, failClosed, submitReceipt, fetchImpl, ... })`

| Option | Default | Purpose |
| --- | --- | --- |
| `baseUrl` | `https://valid8tion.xyz` | Valid8 API base for receipt POSTs |
| `buyerAccount` | required | viem account with `address` and `signTypedData` |
| `minScore` | `60` | Minimum Valid8 health score |
| `failClosed` | `true` | Throw `Valid8CircuitBreakerError` when health fails or blocks |
| `submitReceipt` | `true` | Co-sign and submit seller receipt envelopes |
| `fetchImpl` | `fetch` | Custom fetch for health, paid request, and receipt POST |
| `agentId` | inferred | Agent ID for the health check |
| `endpoint` | request URL | Endpoint used for lookup when `agentId` is not set |
| `onWarning` | console warning | Receipt or circuit breaker warning hook |
| `healthBaseUrl` | `https://quicksilveralgo.com` | Valid8 health API origin |
| `anchorToEas` | unset | Pass through to the receipt API |
| `verifySettlement` | unset | Pass through to the receipt API |

## Errors and warnings

`Valid8CircuitBreakerError` has `code`, `message`, `agentId`, `status`, `score`,
`minScore`, `reasons`, and `decision`. Codes: `agent_unresolved`,
`health_unavailable`, `invalid_health_response`, `agent_not_found`,
`agent_offline`, `agent_spoofed`, `agent_blocked`, `score_below_minimum`.

Warnings use `{ code, message, agentId?, details? }`. Receipt warning codes include
`response_hash_mismatch`, `seller_signature_invalid`, `buyer_mismatch`,
`receipt_submission_failed`, and `receipt_rejected`.

## 0.9.0 additions

- Facilitator receipt verifier: `createFacilitatorReceiptVerifier`, `verifyFacilitatorReceipt` and `attachFacilitatorReceiptVerifier` from `valid8tion-x402/facilitator-receipt`. It registers the `precheck` extension and hooks `onBeforeVerify` and `onBeforeSettle` on an x402 facilitator.
- Express and Hono middleware: `createExpressPrecheckMiddleware` and `createHonoPrecheckMiddleware` from `valid8tion-x402/http-middleware`, with no framework dependency. They read the x402 `PaymentPayload` from the request body or `X-PAYMENT` header and return a 402 JSON body with `code` and `reason` when blocked. Headers over 64 KiB and bodies over 1 MiB are blocked.
- Buyer auto-attach: `attachValid8Fetch` and `attachValid8Axios` from `valid8tion-x402/auto-attach` (aliases `autoAttachValid8Fetch`, `autoAttachValid8Axios`). Both are fail-closed by default; set `failClosed: false` to warn and continue.
- Integrator attribution: pass `integrator` to any client or guard to send `X-Valid8-Integrator`. Helpers `VALID8_INTEGRATOR_HEADER`, `normalizeIntegrator`, `integratorHeaders` and `withIntegratorHeader` are in `valid8tion-x402/attribution`.

## Build and test

```bash
npm run build
npx vitest run src
```

`npm test` targets the monorepo layout (`--root ../..`) and does not run in a standalone clone.
