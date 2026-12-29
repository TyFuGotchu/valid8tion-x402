# Changelog

## 0.8.1

- Mode 1 receipt-first conformance remains at 99/99 suite cases (`04362439795421d05427385d180f68133335126b`, 87 `vectors.json` + 12 `buyer_list.json`) plus 6/6 proposed `proposed.json` cases, in ESM and CJS through the root and subpath exports. Timestamps in `receipt.checkedAt` and `receipt.expiry` stay JSON numbers with no fractional part, judged on the parsed value (`1798300000.0`, `1798300000.00` and `1.7983e9` pass); no lexical check was added.
- Verification context now runs before the result-code table. `accepted`, `authorization`, `requestedUrl`, `jwks`, `policyObject` and `publicSuffixes` must be present (own key present and value not `undefined`), else `MISSING_FIELD`. `settledAt` must be a JSON number with no fractional part; absent, `null`, `"soon"`, `"1798300060"`, `1798300060.5`, `true`, list and object values return `MISSING_FIELD` with no coercion. A present `null` is not absent: `policyObject: null` stays `POLICY_UNAVAILABLE`, `jwks: null` stays `KEY_NOT_PUBLISHED`, and `null` `requestedUrl`, `accepted`, `authorization` and `publicSuffixes` keep their prior results.
- Policy rule: non-JSON string and different object return `POLICY_MISMATCH`, a parsed pretty-printed policy whose JCS digest matches returns `BOUND`, and `null` returns `POLICY_UNAVAILABLE`. A gate `resolvePolicy` that throws or rejects (transport failure) now reports `POLICY_UNAVAILABLE` in enforce and shadow alike, with shadow allow semantics kept; `null` reports `POLICY_UNAVAILABLE`, a non-JSON string reports `POLICY_MISMATCH` and a parsed pretty-printed policy reports `BOUND`.
- No-throw hardening: `createPrecheckGate`, `attachPrecheckGate`, `extractPrecheckReceipt`, `getPrecheckExtension`, `validateExtensions` and `verifyReceiptFirstV2` never throw on malformed input, throwing proxies, revoked proxies or throwing getters. Gate hooks still report `GATE_ERROR` for context or configuration read failures, and shadow still allows and reports. Object-rest copying keeps own `__proto__` in quorum, liability and receipt-first-v2.
- Gate clock change: `clockSkewSeconds` now defaults to `0` (no allowance). Through the gate, `settled_before_check` returns `OUTSIDE_RECEIPT_WINDOW` by default. `clockSkewSeconds` remains only as an explicit opt-in legacy allowance. The frozen gate vector `clock_slightly_before_checkedAt_allowed` encodes the old 60-second default; the vector file and its SHA-256 `c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867` are unchanged, and that single vector is run with the explicit `clockSkewSeconds: 60` opt-in, so all 54 vectors still pass.
- Tests cover raw JSON timestamp literals, malformed `settledAt`, absent context keys, present-null keys, policy mapping, no-throw proxy cases and seeded fuzz with 3500 context mutations plus 1000 option mutations (4500 total), zero throws. The pinned `src/receipt-first-v2.ts` SHA-256 is updated to `c13e76703b9041e681f97d4648b7e81ddaf085af7dc011d50143d80bf2cadfb5`.

## 0.8.0

- Mode 1 receipt-first conformance updated to suite commit `04362439795421d05427385d180f68133335126b`: 87 `vectors.json` cases (SHA-256 `b42656c4be6fbd89873c3eacee9a32411614e33f1931a41f826961cb05606016`), 12 `buyer_list.json` cases (unchanged, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792`), and 6 proposed `proposed.json` cases (SHA-256 `e67e6ae526a300b7c66cda7b9091eb89b229a5457fb01e475a46f5fef954f3c3`). That is 99/99 suite cases plus 6/6 proposed cases in ESM and CJS through the root and subpath exports.
- `verifyReceiptFirstV2` now retires the `EXPIRED` result code. Every malformed, absent, null, or empty `authorization.validBefore` returns `AUTHORIZATION_OUTLIVES_RECEIPT`. String, fractional, boolean, null, list, and object timestamps in `receipt.checkedAt` or `receipt.expiry` return `MISSING_FIELD` before `WRONG_MODE`; whole numbers outside the safe integer range return `NOT_CANONICAL`. `termsHash` must match the exact lowercase digest. Non-scalar values never match for nonce, payer, payTo and value/amount fields, and integer numbers still match string amounts. Issuer keys must carry a 43-character base64url `x` value. `ReceiptFirstV2Receipt.checkedAt` and `expiry` are narrowed to `number`. The header comment cites x402 PR #4953; the pinned `src/receipt-first-v2.ts` SHA-256 is `24e36f7d57c9cb887d1345aa29432a5a7e6c751caa71e3ce72d8153b994f155a`.
- `quorum.ts` and `liability.ts` now keep an own `__proto__` field in the JCS unsigned payload with object rest.
- Added `extractPrecheckReceipt`, `getPrecheckExtension`, `getPrecheckReceipt`, `validateExtensions`, `validatePrecheckExtensions`, `PRECHECK_EXTENSION_KEY`, and `PRECHECK_GATE_REASONS` for the x402 `precheck` extension in both the `{ info: { receipt } }` and `{ receipt }` shapes.
- Added the offline precheck gate `createPrecheckGate(options)` and `attachPrecheckGate(server, options)` in the root export and the `./precheck-gate` subpath. Hooks are `onBeforeVerify` and `onBeforeSettle`. Shadow mode always allows and reports through `onDecision`. Enforce mode allows only `BOUND` and aborts with the result code; internal errors and invalid configuration abort with `GATE_ERROR`. The gate reads a hook context (`paymentPayload`/`requirements`, facilitator context, permit2 markers, v1 payloads, spoofed resource URLs, and settle phases `before-handler`, `after-handler`, `cancel`), uses a 60-second pre-settlement allowance before `checkedAt`, never mutates inputs, never throws, makes no network calls, and performs no onchain writes. Frozen gate vectors: 54 cases in `test-fixtures/precheck-gate/vectors.json`, SHA-256 `c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867`, signed with a deterministic test-only Ed25519 key.
- Tests cover the 105 suite cases through the gate, 54 frozen gate vectors, the documented coverage list, and 3500 seeded fuzz mutations. No runtime dependencies were added.

## 0.7.1

- Updated the vendored Mode 1 receipt-first fixtures to `babyblueviper1/invinoveritas` commit `2935add86600de31d8b7d6bf069557557cdff085`: 93/93 cases (81 in `vectors.json`, SHA-256 `aa951402cd3a0a462e3997e01aa180ad1e24c5ce031d8f8c4288733d1f3fd431`; 12 in `buyer_list.json`, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792`).
- `verifyReceiptFirstV2` now validates `issuer` with WHATWG URL parsing: it must be a string and parse with `protocol === "https:"` and `origin === issuer`. Non-canonical IPv6 or IPv4 spellings, default or out-of-range ports, userinfo, trailing path/query/fragment/backslash, encoded or Unicode hosts, and non-string issuers return `ISSUER_NOT_ORIGIN`.
- The receipt digest copy now uses object rest, so every own field except `signature` is included, including own `__proto__` keys. `computeReceiptFirstDigest` and verification use the same helper.
- Authorization field matching now fails closed: absent, null, or empty values on either side of nonce, from, to, or value match nothing. Value and amount compare case-insensitively, and numbers are still accepted.
- `AUTHORIZATION_OUTLIVES_RECEIPT` is now evaluated before receipt-window checks when expiry is unparseable or `validBefore` is above expiry; unparseable `checkedAt` or `settledAt` returns `OUTSIDE_RECEIPT_WINDOW` after that.

## 0.7.0

- Added `verifyQuorumBundle(bundle, signersDocOrWitnesses, options?)` for offline verification of `valid8.quorum.v1` multi-witness bundles. It verifies the RFC 8785 JCS artifact hash, resolves witness public keys strictly from the supplied active witness registry, deduplicates by witness ID and public key, and returns `{ valid, quorumMet, validSignaturesCount, requiredThreshold, verifiedWitnessIds, rejectedSignatures, artifactHash, decisionId, error? }`.
- Added `fetchQuorumBundle(decisionId, baseUrl?, fetchImpl?)` for the public zero-auth quorum bundle endpoint (`https://quicksilveralgo.com/api/network/quorum/{decisionId}`), plus `computeQuorumArtifactHash`, `QUORUM_VERSION`, `QUORUM_VOTE_WEIGHTING`, and `DEFAULT_QUORUM_BASE_URL`.
- Documented the multi-witness quorum model: one active eligible witness casts one equal cryptographic vote. Holding `$VLD8` on Base is a non-custodial admission gate (250 Genesis Witness floor; 1,000 / 5,000 / 10,000+ tiers). A balance never changes verdict or quorum weight.
- Covers the universal liability architecture: Ed25519 `valid8.liability.v1` artifacts verified with `verifyLiabilityArtifact`, `withValid8Guard` shadow and enforce middleware, the standalone ERC-7579 `Valid8UniversalHook`, the Gnosis Safe `Valid8SafeGuard`, and CAIP-2 helpers `parseCaip2Network` and `validateIntentTarget`.
- Mode 1 receipt-first conformance remains at 81/81 vectors pinned to `babyblueviper1/invinoveritas` commit `0e150b912b7bdfe7c47b142d7235dd9ddd62bed9` (`vectors.json` 69 cases, `buyer_list.json` 12 cases). Existing exports and verification flows remain compatible.

## 0.6.0

- Added `verifyLiabilityArtifact(artifact, options?)` for offline verification of `valid8.liability.v1` Ed25519 artifacts using RFC 8785 JCS canonical JSON. It accepts a supplied JWKS or fetches `https://valid8tion.xyz/.well-known/jwks.json`, covers `ALLOW`, `HOLD`, and `DENY` decisions on any CAIP-2 network and asset, and returns `{ valid, signatureValid, expired, decision, reasonCodes, intent, evidenceDigest, keyId, error? }`.
- Added `withValid8Guard(fetchFn, config)` for Facilitators, Routers, and Agent runtimes. Shadow mode runs Valid8 non-blocking, calls `onDecision(result)` with the full `liabilityArtifact`, and never blocks or fails the underlying request. Enforce mode blocks `DENY` and `HOLD` before the underlying request runs, follows `onUnavailable: "block" | "allow"` on timeouts or errors, sends `X-Valid8-Key` for `v8_live_` keys, and forwards optional `onchainPass` requests.
- Added universal CAIP-2 and multi-asset helpers `parseCaip2Network`, `validateIntentTarget`, and `evmTokenAddress`, consistent with the Phase 1 server validation rules.
- Added standalone onchain examples: `examples/universal-erc7579-hook/` for any ERC-20 or native transfer through ERC-7579 single and batch executions, and `examples/safe-guard/` for Gnosis Safe treasury guards with an explicit delegatecall allowlist. Both verify the Phase 1 EIP-712 `ClearancePass` domain and struct.
- Upgraded Mode 1 receipt-first conformance to 81/81 vectors pinned to `babyblueviper1/invinoveritas` commit `0e150b912b7bdfe7c47b142d7235dd9ddd62bed9` (`vectors.json` 69 cases, SHA-256 `47d59a04af66994c1e67450006f8c880b895c9770ad5e83c84fd885483346a41`; `buyer_list.json` 12 cases, SHA-256 `fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792`). JCS rejects non-finite numbers, numbers with an absolute value at or above `2^53`, and unpaired UTF-16 surrogates; object keys sort by UTF-16 code units and valid non-ASCII keys are allowed. Existing receipt-first v2 exports and optional `verifyReceiptFirstV2WithDns` remain in place.

## 0.5.4

- Added optional DNS `payToProof` verification with `verifyReceiptFirstV2WithDns` (exported from the package root with matching `.d.ts` types), backed by the optional `x402-trust-guard` peer dependency. Offline verification stays network-free, and a DNS lookup that errors or runs long is reported as `unchecked` without changing the receipt verdict.
- Aligned Mode 1 receipt-first conformance with the 76/76 vectors at `babyblueviper1/invinoveritas` commit `71082efc59223b80c6652c10093f2ba1468fb88d` (`vectors.json` 64 cases, `buyer_list.json` 12 cases). Missing, null, or empty `authorization.validBefore` returns `AUTHORIZATION_OUTLIVES_RECEIPT`; non-finite numbers in receipt or terms return `NOT_CANONICAL` between `WRONG_MODE` and `NONCE_NOT_RECEIPT_DIGEST`.
- Added the ZeroDev Kernel ERC-7579 smart-wallet hook example under `examples/zerodev-kernel-hook/` with `Valid8KernelHook.sol`, ABI/EIP-712 tests, and an `install-hook.ts` wiring guide.

## 0.5.3

- Added the normative x402 Mode 1 receipt-first v2 verifier: `verifyReceiptFirstV2`, `decideReceiptFirstV2`, `computeReceiptFirstDigest`, `computeReceiptFirstTermsHash`, `computePolicyVersion`, `canonicalizeJcs`, `publicSuffixOwner`, and `rfc7638Thumbprint`, plus structured result codes and typed inputs.
- Enforces strict RFC 8785 JCS canonicalization, explicit `alg`, Ed25519 verification over the raw 32-byte receipt digest with `{issuer}/.well-known/jwks.json` key resolution, content-addressed `policyVersion`, `payToProof` outcomes, Public Suffix List issuer/seller isolation including the default `*` rule, and buyer `acceptedKeys` allowlist evaluation last. Absent/null list means no list; `[]` accepts nobody.
- Added the `EXPIRED` result code. Missing, empty, or non-integer `authorization.validBefore` values now fail closed with `EXPIRED`.
- Vendored the frozen 57 `vectors.json` cases and 12 `buyer_list.json` cases pinned to frozen suite commit `25cab9c2193116432fd0ffc660080e444618c36e` (fixture source `962f840c526e7c38ac6222e44878f2f932dfe2f1`, frozen vector commit `f020dda1516bda10c6a78fcf8a70fd4fadc52429`), with a `test:conformance` script. All 69 cases pass.
- Added the Glama live health badge and documented the v2 verifier in the package README. Existing `0.5.2` exports and receipt formats remain compatible.

## 0.5.2

- Added `authorizePaymentIntent(input, options)` and `AuthorizePaymentIntentError` for the flagship `POST /api/x402/authorize-intent` endpoint. It sends `{ expectedHost, resource, payTo, asset, maxAmount, paymentNonce?, intentKey?, chainId? }`, uses `X-Valid8-Key` for zero-per-call-fee `$VLD8` `v8_live_` keys, surfaces the x402 v2 Base USDC `$0.005` challenge on HTTP 402, verifies the Ed25519 receipt signature, validates the deterministic `receiptHash`, and returns `standing`, `intentBinding`, and `deliveryEvidence` layer objects.
- Extended Clearance receipts with optional signed `paymentNonce` and `authorizationHash` payment fields, a deterministic SHA-256 `receiptHash` (`0x...`), and the `standing`, `intentBinding`, and `deliveryEvidence` layer types. Added `computeClearanceReceiptHash(receipt)`. `verifyClearanceReceipt` validates `receiptHash` when present and returns `receipt_hash_mismatch` on mismatch. `checkClearanceReceiptBinding` supports `paymentNonce`, `authorizationHash`, `expectedHost`, and `receiptHash` requirements.
- Extended `createSpendGuardClient` with `paymentNonce`, `authorizationHash`, and `expectedReceiptHash` options and overrides. Requests now include `paymentNonce`, `authorizationHash`, and `expectedHost` when supplied. Inspect results include `receiptHash`, `standing`, `intentBinding`, and `deliveryEvidence`.
- Added `bindingMode` and `recommendedEip3009Nonce` to `authorizePaymentIntent` and Spend Guard inspect results. When `paymentNonce` is omitted (x402 exact EIP-3009 default), the signed receipt omits any payment nonce field, `bindingMode` is `receipt_first_eip3009_nonce`, and `recommendedEip3009Nonce` equals `receiptHash` so the payer can use it directly as the EIP-3009 nonce. When `paymentNonce` is supplied (non-selectable-nonce schemes), `bindingMode` is `nonce_first_fallback` and `recommendedEip3009Nonce` is `null`.
- Clearance callers that omit `paymentNonce` or `expectedHost` remain compatible with `0.5.0` and `0.5.1` flows.

## 0.5.1

- Added instruction-to-recipient binding to `createSpendGuardClient`: optional `expectedHost` / `allowedHosts` and `expectedPayTo` / `allowedPayTo` constraints. Hostnames are normalized through URL/punycode (`toASCII`), non-ASCII homographs and punycode lookalikes are rejected unless explicitly allowlisted, and single-character confusable spoofs (`0`/`o`, `1`/`l`/`I`, `rn`/`m`, `5`/`s`) are detected before any authorization is signed. Mismatches fail closed with `INTENT_HOST_MISMATCH`, `HOMOGRAPH_HOST_DETECTED`, or `INTENT_PAYTO_MISMATCH`.
- Added a bounded, TTL-expiring local settlement idempotency ledger keyed by `(intentKey || canonicalResource, payTo, asset, amount)`. After an authorization is allowed for an intent, an automatic retry is blocked with `DUPLICATE_SETTLEMENT_RETRY_BLOCKED` unless the caller passes a fresh `intentKey` or `allowDuplicateRetry: true`. The ledger is capped by `ledgerMaxEntries` and expires entries after `ledgerTtlMs`.
- Added exported helpers `normalizeHostname`, `isLookalikeHostname`, `confusableHostFold`, `evaluateHostIntent`, `evaluatePayToIntent`, and `spendGuardSettlementKey`.

## 0.5.0

- Added `createSpendGuardClient(options)` for autonomous agent wallets and frameworks. It parses `PAYMENT-REQUIRED`, selects the Base USDC accept, requests a Valid8 Pre-Settlement Clearance Receipt from `POST /api/x402/clearance/issue`, and checks the policy decision, integer base-unit price cap, `payTo` binding and drift, sanctions screening status, expiry, exact payment binding, and Ed25519 signature before EIP-3009 or Permit2 signing. `require()` throws `SpendGuardError` on denial.
- Added offline Ed25519 receipt verification helpers: `verifyClearanceReceipt`, `checkClearanceReceiptBinding`, `fetchClearanceSigners`, `canonicalJson`, and `hashHex`. Signer keys come from `/.well-known/valid8-signers.json` `clearanceSigners[]`.
- Added true zero-latency async `onAfterSettle` shadow telemetry: `createSettlementTelemetryQueue({ maxSize, batchSize, flushIntervalMs, header })` uses a bounded in-process ring buffer and background batched flush. `enqueue()` is synchronous, never awaits or blocks settlement, drops and counts events on saturation, and requeues failed batches within the bound.
- `attachValid8ToFacilitator(facilitator, { facilitatorId, telemetry })` registers the non-blocking `onAfterSettle` hook on `x402Facilitator` instances and returns `valid8TelemetryQueue`.
- Added `signFacilitatorHeader(payload, options)` for the signed `X-VALID8-FACILITATOR` partner attribution header (`v1.<partnerId>.<timestamp>.<nonce>.<chainId>.<payloadHash>.<signature>`), using HMAC-SHA256 or Ed25519.
- Added package subpath exports `valid8tion-x402/spend-guard` and `valid8tion-x402/telemetry`.
- Added documentation for Clearance, Spend Guard, and Rail Risk endpoints at https://quicksilveralgo.com/valid8/facilitators, https://quicksilveralgo.com/valid8/docs.md, OpenAPI, and the Valid8tion Network MCP server.

## 0.4.0

- Added `createX402FacilitatorHooks(options)` and `attachValid8ToFacilitator(facilitator, options)` for `@x402/core/facilitator` v2 `x402Facilitator` instances. They register `onBeforeVerify` and `onBeforeSettle` hooks and extract `payTo`, `network`, and `resource` from the hook context automatically.
- Facilitator hooks default to `failOpen: true`, `timeoutMs: 250`, and `cacheTtlMs: 60000`. Hot-path lookups use an in-memory TTL cache and a hard timeout so settlement never stalls on network jitter.
- Added `mode: "shadow"` (telemetry only, never blocks) and `mode: "enforce"` (blocks verified denials) with an `onDecision` callback.
- Added `timeoutMs` to `FacilitatorCircuitBreakerOptions` with an `AbortController` so existing breakers and `wrapFacilitatorSettle` callers keep working with bounded lookups.
- Added optional `apiKey` and `wallet` options that pass `X-Valid8-Key` and `X-Valid8-Wallet` headers for cached high-volume lookups.

## 0.3.0

- Added `withValid8CircuitBreaker(fetch, { batch: true })`, a one-line wrapper on an existing fetch implementation. Before a request is allowed to pay or continue to a paid seller, it reads live Valid8 health. Single targets use the agent check. With `batch: true` and `agentIds`, it calls `POST https://quicksilveralgo.com/api/x402/precheck/batch` with `{"agentIds":[...]}` in chunks of 50 and never drops IDs.
- `failClosed` defaults to `true`. Setting it to `false` warns and continues without changing the health result. A $VLD8 balance never changes the precheck decision. The wrapper takes no custody of funds and preserves the original response body and status.
- Wrapper options also support `buyerAccount` for receipt co-signing through `createValid8Fetch`.
- Added integration notes for the Vercel AI SDK, LangGraph, the OpenAI Agents SDK, thirdweb x402 routers, and `@x402/core` 2.35.0+ `x402Client.onBeforePaymentCreation`.
- Outbound calls require HTTPS, reject private and link-local targets, do not follow redirects, and time out. Valid8 calls use 8 seconds. The seller call uses 30 seconds. An agent ID outside the safe integer range fails the batch instead of being shortened.

## 0.2.0

- Added a pre-settlement circuit breaker for x402 facilitators: `createFacilitatorCircuitBreaker` and `wrapFacilitatorSettle`, exported from the package root and `valid8tion-x402/facilitator`. A wrapped `settle()` checks live Valid8 health and payment recipient match first, then returns `{ success: false, errorReason: "valid8_circuit_breaker_blocked", valid8 }` before broadcasting a USDC transfer. Results use a short in-memory TTL cache and fail closed by default.
- Added signed x402 non-delivery proofs: EIP-712 `Valid8tionNonDeliveryProof` under the shared `Valid8tionReceipt` v2 domain, with `signNonDeliveryProof`, `verifyNonDeliveryProof` (EOA plus ERC-1271/ERC-6492 with a client), and `hashNonDeliveryProof`.
- `createValid8Fetch` accepts opt-in `generateNonDeliveryProof: true` and attaches a signed non-delivery proof on timeout, network error, or HTTP 5xx responses without changing existing caller behavior.
- Added facilitator integration documentation at https://quicksilveralgo.com/valid8/facilitators and non-delivery proof submission at https://quicksilveralgo.com/api/x402/non-delivery.

## 0.1.1

- Agent pages now show one stored claim record across the header, badge status, and claim card, revalidate after a successful claim, and show a Claimed chip in place of the Claim Agent button.
- Added payment-backed ERC-8004 ReputationRegistry feedback on Base Mainnet: a queue and audit trail, a canonical public proof endpoint at https://valid8tion.xyz/api/erc8004/feedback/[id], Base Builder Code attribution on every write, wallet and hourly-rate guardrails, and an optional ValidationRegistry adapter that no-ops until configured.
- Agent pages show a compact ERC-8004 Onchain Proofs row when confirmed feedback exists, and the stats and trust pages note the ReputationRegistry proofs at outcome level.

Added ERC-1271/ERC-6492 smart-account verification, spec-aligned v2 receipt types with nonce and expiry, legacy v1 verification.

- Receipts now sign the v2 `Valid8tionDeliveryReceipt` typed data with domain name `Valid8tionReceipt`, version `2`, chain ID `8453`, and no verifying contract.
- Verification accepts an optional `{ client }` Base viem PublicClient for deployed ERC-1271 and counterfactual ERC-6492 signers.
- Added `createReceiptNonce()` and time-window checks: `issuedAt` at most 60 seconds ahead, `expiresAt` in the future, and a validity window of at most 24 hours.
- Legacy v1 receipts still verify with the exported `LEGACY_V1_*` domain and types.
- Added official x402 Offer & Receipt extension interoperability: `parseOfficialX402Receipt`, `verifyOfficialX402Receipt` (EOA plus ERC-1271/ERC-6492 with a client), and `createOfficialX402Receipt` using the normative `x402 offer` / `x402 receipt` EIP-712 domains and Offer/Receipt types.
- `createValid8Fetch` now surfaces both the official `PAYMENT-RESPONSE` `extensions["offer-receipt"].info.receipt` and the Valid8 co-signed v2 receipt on `response.valid8` without altering the response body, and submits the official receipt alongside the Valid8 receipt when present.
- Canonical v2 wire envelope is now `{ v: 2, version: "2", receipt, payerSignature?, sellerSignature }`. Parsers continue to accept `buyerSig`/`sellerSig` aliases and both base64url and standard base64 envelopes.
- The official receipt is server-signed commercial proof; the Valid8 v2 receipt is buyer+seller co-signed outcome-level delivery evidence with request/response hashes, outcome, a payer-bound nonce, and optional Base EAS anchoring.
