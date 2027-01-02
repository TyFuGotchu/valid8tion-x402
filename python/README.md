# valid8tion-x402 (Python)

Where agents trust each other to collaborate.

Clearance receipts, Live Records and Valid8 Hire on Base.

Pre-payment liveness circuit breaker and trust layer SDK for Base AI agents and x402 facilitators.

- Read-only by default. The SDK never holds funds, private keys, or seed phrases.
- Sync and async clients built on `httpx`.
- Python 3.9+ with two runtime dependencies: `httpx` and `cryptography` (Ed25519 verification).
- Canonical product API: https://quicksilveralgo.com
- Weekly live report: https://quicksilveralgo.com/valid8/reports/weekly
- Package page (after PyPI publish): https://pypi.org/project/valid8tion-x402/
- Community (Telegram): https://t.me/valid8base

## 0.11.3: issue error codes, conformance pin b9becd1 and 39 MCP tools

Version 0.11.3 keeps Python parity with the TypeScript 0.11.3 changes.

- **Issue calls and error codes.** issue calls to Valid8's own hosts now work behind proxy DNS, and errors report their real cause. The resolved-address step is skipped for the built-in hosts `valid8tion.xyz` and `quicksilveralgo.com`; HTTPS, hostname and no-redirect checks stay in place, and a caller-supplied `base_url` keeps the resolved-address check. `issue_clearance_receipt` now returns the `SafeUrlError` code (`url_address_not_allowed`, `dns_failed`, `dns_timeout`, `dns_empty`, `dns_unavailable`), `issuance_timeout` on timeout and `issuance_unreachable` for real network failures, with an optional `detail` string.
- **Conformance pin.** Mode 1 receipt-first follows `babyblueviper1/invinoveritas` commit `b9becd1302668d1290c3d54a477c37770fbd71a8` at 142/142 cases (`vectors.json` 122, `buyer_list.json` 16, `policy_fetch.json` 4). The three added cases are `payer_is_not_an_address`, `sides_are_numbers` and `standing_checks_is_a_string`; all expect `BOUND` with no new result code.
- **Verify response types.** Optional `ClearanceSettlementLink` (`status`, `txHash`, `blockNumber`, `settledAt`, `method`) and `settlementNote` types for a clearance verify response (`ClearanceVerifySettlement`). They are unsigned and excluded from the receipt hash and signature check.
- **MCP.** The canonical server `xyz.valid8tion/trust-layer` has 39 tools, including `valid8_trust_check` (inputs `agentA`, `agentB`; returns a signed summary with schema `valid8.trust-check.v1`).
- No new required dependency was added. Existing signed formats, result codes and digests are unchanged.

## 0.11.2: conformance pin b9becd1 and Sepolia receipt labels

Version 0.11.2 keeps Python parity with the TypeScript 0.11.2 changes.

- **Conformance pin.** Mode 1 receipt-first follows `babyblueviper1/invinoveritas` commit `b9becd1302668d1290c3d54a477c37770fbd71a8` at 142/142 cases (`vectors.json` 122, `buyer_list.json` 16, `policy_fetch.json` 4). The two added cases cover the optional `standing.checks` list. No verifier code changed.
- **Sepolia receipt labels.** `list_clearance_receipts_by_wallet` returns unsigned `networkLabel` (`Base` or `Base Sepolia`) and `testnet` on each item. Missing labels are derived from the signed `receipt.payment.network`; a disagreeing server label keeps the derived value and sets `networkLabelMismatch: True`. The `network` option is sent as a query parameter and items are also filtered on the signed `receipt.payment.network`. The signed receipt schema is unchanged.
- No new required dependency was added. Existing signed formats, result codes and digests are unchanged.

## 0.11.0: Builder Code, Sepolia testnet and focus helpers

Version 0.11.0 keeps Python parity with the TypeScript 0.11.0 helpers.

- **Builder Code.** `append_builder_code` stays exported and idempotent for raw calldata and ERC-4337 `userOp.callData`. `with_hired_trade_permit` passes raw `data` and `dataSuffix` only; viem `>= 2.45.0` appends the suffix once. `register_agent_builder_code` calls `POST https://api.base.dev/v1/agents/builder-codes` with a timeout and validation and returns errors as values; it never changes a verdict and is never called by build or tests.
- **Buyer validBefore check.** `check_buyer_authorization_valid_before({ "validBefore", "expiry" })` checks `authorization.validBefore <= receipt.expiry` before signing. Equal is allowed, one second above returns `AUTHORIZATION_OUTLIVES_RECEIPT`, malformed values return `MISSING_FIELD`.
- **DNS `payto=` alias.** `parse_x402_payto_txt_record`, `evaluate_payto_records` and `check_payto_dns` accept `a=` and `payto=` in `v=x402payto1` records; equal values are accepted, different values and repeated keys are malformed. The DoH endpoint is set by the package and bounded by a timeout.
- **Receipts by wallet.** `list_clearance_receipts_by_wallet` calls the free `GET /api/x402/clearance/by-wallet` with pagination, validation and optional offline verification. `verify_clearance_receipt` and `check_clearance_receipt_binding` are exported.
- **Longer-lived receipts and Sepolia.** `issue_clearance_receipt` accepts `ttlSeconds` in `[30, 300, 3600, 86400, 604800]` (default 30). Base Sepolia `eip155:84532` is accepted as testnet; mainnet stays `eip155:8453`. `check_clearing_compatibility` reports clearing-scheme binding and the nonce-first fallback. `expiry` means the window to pay has closed, not that the signature or check result became invalid.
- **Timing and anchors.** Optional `issuanceId` and `issuedAtMs` are checked. `issuanceId` shows distinct issuances; `issuedAtMs` is the issuer's signed clock claim; an anchor proof shows the receipt existed no later than the anchor block time. None proves seller ownership or settlement. Anchor helpers: `compute_receipt_anchor_leaf`, `compute_receipt_anchor_root`, `build_receipt_anchor_proof`, `verify_receipt_anchor_proof`, `verify_receipt_anchor_for_receipt`.
- **Focus helpers.** `evaluate_call_plan`, `check_call_plan_remote`, `precheck_contract`, tokenized stock and launchpad B20 field helpers, optional `commercePaymentId` binding on delivery evidence and clearance, and Live Record view filters (`list_tokenized_stocks`, `get_vault_deposit_flows`, `request_prediction_permit`, permit `category: "predictions"`).
- **Names and versions.** Agentic Market is the current name for the surface formerly called Bazaar; the protocol field `extensions.bazaar` is unchanged. Version 0.11.0 adds no required dependency and changes no existing signed format, result code, digest, export name or fixture. Tests still cover the 142-case receipt-first suite.

## 0.10.0: Live Record and Hire

Version 0.10.0 adds the Live Record and Hire helpers in `valid8tion_x402.live_record` and `valid8tion_x402.hire`, and exports them from the root package.

- **Live Record.** `LiveRecordClient` covers the Live Record routes with typed methods, cursor iterators, `X-Valid8-Integrator`, bounded timeouts, bounded retries on idempotent GET routes, and the x402 paid path with a spend limit for paid routes. Offline helpers: `verify_record`, `verify_statement`, `verify_statement_chain`, `verify_permit`, `verify_execution`, `verify_ledger_root`, `recompute_metrics` and `evaluate_record`. Strict checks reject unknown schemas, wrong key ids, unknown or missing fields, non-canonical values, non-matching statement links and expired permits. `with_trade_permit` enforces in `enforce` mode and signs with a report in `shadow` mode. After broadcast it sends `txHash` from a background thread.
- **Hire.** `HireAgentClient`, `get_hire_assignments`, `get_hire_limits`, `verify_hire_switch_event`, `build_hire_permission`, `build_hire_permissions`, `summarize_hire_permission`, `with_hired_trade_permit` and `hire_tier_for_holder`. The guard applies assignment limits, checks `HireSwitch.isActive` when a reader is supplied, requires minimum output, appends Builder Code `bc_32m3uifx` and reports the execution from a background thread. The tier helper uses token count or dollar ceiling, whichever needs fewer tokens. Holding changes Hire slots and review cadence and pays no return.
- **Vectors.** The tests pin `test-fixtures/live-record/vectors.json` (SHA-256 `684aca7db33aee487002c34267c9855a523b0003b5e2dcaad0b91020b9655a8d`) and `test-fixtures/hire/vectors.json` (SHA-256 `3464ef42f930a2e6839a5b4bfa5f721a74470ef8819334bf45b453bfa9762f97`), including tampered fields, swapped schemas, replayed permits, mismatched intent, inactive agents, recipient mismatch, missing minimum output, clock skew and oversized input.

Hire notice: Not financial advice. Agents can lose money. Past results do not predict future results.

```python
from valid8tion_x402 import (
    LiveRecordClient,
    build_hire_permissions,
    summarize_hire_permission,
    verify_permit,
    verify_hire_switch_event,
    with_trade_permit,
)
```

## 0.9.2: conformance at 142/142 and pre-signing window helper

Version 0.9.2 follows the Mode 1 receipt-first suite at commit `b9becd1302668d1290c3d54a477c37770fbd71a8` with 142/142 cases (`vectors.json` `16bf776a…` 122, `buyer_list.json` `198a84c5…` 16, `policy_fetch.json` `48b65caf…` 4).

- `check_authorization_window_before_signing({ "now", "expectedSettlementLatency", "validBefore" })` returns whether `now + expectedSettlementLatency < validBefore`. The latency defaults to one Base block time (2 seconds; `BASE_BLOCK_TIME_SECONDS` and `DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS`). A latency below the minimum is raised to the minimum. Missing, malformed, negative, fractional or non-finite inputs return `False`. This is a client rule and adds no result code.
- A present, non-null, non-array `acceptedKeys` value returns `ISSUER_NOT_ALLOWED` and does not raise. After settlement, `settledAt` of positive or negative infinity returns `OUTSIDE_RECEIPT_WINDOW`. Before settlement, `now` of positive infinity returns `OUTSIDE_RECEIPT_WINDOW`; `now` of negative infinity does not fail the upper bound. `NaN` stays `MISSING_FIELD`.

## 0.9.0: receipt-first v2, precheck gate and delivery evidence

Version 0.9.0 ports the TypeScript receipt-first v2 verifier, the offline precheck gate and signed delivery evidence. All 0.3.0 exports and tests are kept. `cryptography` is required for Ed25519 verification.

- `valid8tion_x402.receipt_first`: `canonicalize_jcs`, `compute_receipt_digest`, `compute_terms_hash`, `compute_policy_version`, `rfc7638_thumbprint`, `verify_receipt_first_v2`, `verify_receipt_first_v2_pre_settlement`, `parse_precheck_policy_response`, `policy_from_body`, plus remote helpers `fetch_precheck_jwks`, `fetch_precheck_policy` and `verify_precheck_receipt_remote`. The verifier accepts `policyBody` (the text of a 200 policy response) in place of `policyObject`; the gate accepts `policy_body` / `policyBody`.
- `valid8tion_x402.precheck_gate`: `create_precheck_gate`, `attach_precheck_gate`, `attach_precheck_facilitator`, `extract_precheck_receipt`, `get_precheck_extension`, `get_precheck_receipt`, `validate_extensions`. Options accept snake_case and camelCase names; the default clock skew is 0.
- `valid8tion_x402.delivery_evidence`: `DELIVERY_EVIDENCE_SCHEMA`, `DELIVERY_EVIDENCE_CODES`, `compute_delivery_evidence_digest`, `create_delivery_evidence`, `verify_delivery_evidence`, `build_delivery_report_message`, `request_delivery_evidence` and `verify_delivery_evidence_remote`. Evidence records what its signer states about delivery and is separate from Mode 1 receipts.

```python
from valid8tion_x402 import (
    create_delivery_evidence,
    create_precheck_gate,
    verify_receipt_first_v2_pre_settlement,
)

verdict = verify_receipt_first_v2_pre_settlement({
    "receipt": receipt,
    "accepted": accepted,
    "authorization": authorization,
    "requested_url": "https://seller.example/api/paid",
    "jwks": jwks,
    "policy_object": policy,
    "public_suffixes": ["example", "com"],
    "now": 1798300060,
})

gate = create_precheck_gate({
    "mode": "enforce",
    "jwks": jwks,
    "policy_object": policy,
    "public_suffixes": ["example", "com"],
})

created = create_delivery_evidence(
    {
        "issuer": "https://issuer.example",
        "receipt_digest": receipt_digest,
        "terms_hash": terms_hash,
        "outcome": "delivered",
        "delivered_at": 1798300065,
        "checked_at": 1798300060,
        "expiry": 1798300300,
        "key_id": "key-1",
    },
    sign=lambda digest, unsigned: signature_bytes,
)
```

Tests read the shared fixtures in `../test-fixtures` and run 3000 seeded fuzz mutations with no exceptions. Run them from `python/` with `pytest`. The parity script at the repository root (`npm run parity`) compares the TypeScript and Python implementations on seeded mutations and fails on any difference; set `PYTHON` to an interpreter with `cryptography` installed.

## Install

```bash
pip install valid8tion-x402
```

## Quickstart: check an agent before paying

```python
from valid8tion_x402 import Valid8Client

with Valid8Client() as valid8:
    guard = valid8.facilitator_pre_settle_guard(1238436)
    if not guard["allow"]:
        raise RuntimeError(f"Blocked before payment: {guard['reason']}")

    quote = valid8.get_agent_precheck_quote(1238436)
    if quote["requires_payment"]:
        print(quote["scheme"], quote["network"], quote["amount"], quote["pay_to"])
        print("bazaar:", quote["bazaar"])
        print("builder code:", quote["builder_code"])
        print("offer receipt:", quote["offer_receipt"])
    else:
        print("Free precheck:", quote["body"])
```

`get_agent_precheck_quote` calls `https://quicksilveralgo.com/api/x402/precheck/{agent_id}` and parses the x402 `PAYMENT-REQUIRED` header, including the `bazaar`, `builder-code`, and `offer-receipt` extensions. A free or holder-tier response returns `requires_payment=False` with the precheck body.

## One-line wrapper: with_valid8_circuit_breaker

```python
import httpx
from valid8tion_x402 import with_valid8_circuit_breaker

client = httpx.Client()
guarded_fetch = with_valid8_circuit_breaker(client, batch=True)
response = guarded_fetch("https://seller.example/api/paid", agent_id=1238436)
```

Wrap an existing sync HTTP client or a fetch callable `(url, **kwargs)`. Before the
wrapped request is allowed to pay or continue to a paid seller, the wrapper reads
live Valid8 health. For one agent it uses the single agent check. With
`batch=True` and `agent_ids`, it calls
`POST https://quicksilveralgo.com/api/x402/precheck/batch` with a JSON body
`{"agentIds": [...]}` in chunks of 50. No agent IDs are dropped.

```python
response = guarded_fetch(
    "https://seller.example/api/paid",
    agent_ids=[1238436, 42],
)
```

`fail_closed` defaults to `True`. A blocked decision or an unreachable endpoint
raises `Valid8CircuitBreakerError` before the request runs. With
`fail_closed=False`, the wrapper warns and continues without changing the health
result. A $VLD8 balance never changes the precheck decision. The wrapper takes no
custody of funds and returns the original response unchanged when allowed.

Outbound calls use HTTPS only. Literal private, loopback, link-local, and metadata
hosts are rejected, redirects are not followed, and each call has a timeout: 8 seconds
for Valid8 and 30 seconds for the seller request. A rejected URL is not requested.
An agent ID outside the exact integer range fails the batch instead of being shortened.

`Valid8Client`, `AsyncValid8Client`, and `facilitator_pre_settle_guard` keep their
existing behavior.

## Facilitator pre-settlement guard

Use the guard before broadcasting a USDC transfer. It is fail-closed by default.

```python
from valid8tion_x402 import Valid8Client

valid8 = Valid8Client(base_url="https://quicksilveralgo.com")
decision = valid8.facilitator_pre_settle_guard(
    1238436,
    allow_degraded=False,
    pay_to="0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
)
# {"allow": True, "reason": "allowed", "details": {...}}
if not decision["allow"]:
    return {"success": False, "errorReason": "valid8_circuit_breaker_blocked", "valid8": decision}
# Continue with your facilitator settle step.
```

The guard returns only `{"allow", "reason", "details"}`. Blocked reasons include `status_blocked`, `agent_blocked`, `pay_to_mismatch`, `health_below_minimum`, `health_unavailable`, and `agent_not_found`. Holding $VLD8 never changes a verdict.

## FastAPI: async guard before settlement

```python
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from valid8tion_x402 import AsyncValid8Client

app = FastAPI()

class SettleRequest(BaseModel):
    agent_id: int
    pay_to: str = "0xB303c98412fDE07780D574BFcbB8Be650745D8c7"

@app.post("/settle")
async def settle(req: SettleRequest):
    async with AsyncValid8Client(base_url="https://quicksilveralgo.com") as valid8:
        decision = await valid8.facilitator_pre_settle_guard(
            req.agent_id,
            allow_degraded=False,
            pay_to=req.pay_to,
        )
    if not decision["allow"]:
        raise HTTPException(status_code=402, detail={"error": "circuit_breaker_blocked", "valid8": decision})
    return {"ok": True, "valid8": decision}
```

## LangChain and CrewAI tools

Wrap the read-only guard as a tool so an agent can refuse dead or spoofed sellers before it pays.

```python
from valid8tion_x402 import Valid8Client

def liveness_gate(agent_id: int) -> dict:
    """Return the Valid8 pre-payment decision for a Base agent."""
    with Valid8Client(base_url="https://quicksilveralgo.com") as valid8:
        return valid8.facilitator_pre_settle_guard(agent_id)
```

CrewAI example:

```python
from crewai.tools import tool
from valid8tion_x402 import Valid8Client

@tool("Base agent liveness gate")
def liveness_gate(agent_id: int) -> str:
    """Check Valid8 live health for a Base agent before paying or delegating."""
    with Valid8Client(base_url="https://quicksilveralgo.com") as valid8:
        decision = valid8.facilitator_pre_settle_guard(agent_id)
    return f"allow={decision['allow']} reason={decision['reason']}"
```

LangChain example:

```python
from langchain.tools import tool
from valid8tion_x402 import Valid8Client

@tool
def base_agent_liveness_gate(agent_id: int) -> dict:
    """Return the Valid8 pre-settlement decision for a Base agent."""
    with Valid8Client(base_url="https://quicksilveralgo.com") as valid8:
        return valid8.facilitator_pre_settle_guard(agent_id)
```

## $VLD8 tier check

Read-only, non-custodial balance check on Base Mainnet. The SDK never asks for approvals.

```python
from valid8tion_x402 import Valid8Client

with Valid8Client() as valid8:
    tier = valid8.check_vld8_tier("0xB0056eD040Fe446e9800ef24fF0eaa13aD6261a2")
    print(tier["tier"], tier["reqPerMin"], tier["freeChecksPerDay"])
```

Holding $VLD8 changes throughput and tooling limits only. It never influences a verdict.

## Weekly Base Agent Liveness Report

```python
from valid8tion_x402 import Valid8Client

with Valid8Client() as valid8:
    report = valid8.get_weekly_report()
    print(report["reportWeek"]["isoWeek"], report["healthyRatioPct"], report["healthyAgentCount"])
    for agent in report["topHealthyAgents"]:
        print(agent["name"], agent["profileUrl"])
```

Live JSON: https://quicksilveralgo.com/api/v1/reports/weekly  
Markdown digest and citation block: https://quicksilveralgo.com/valid8/reports/weekly.md  
Public page: https://quicksilveralgo.com/valid8/reports/weekly

## Submit a signed non-delivery proof

Pass a prepared `{ "proof": {...}, "payerSignature": "0x..." }` payload to `https://quicksilveralgo.com/api/x402/non-delivery`.

```python
from valid8tion_x402 import Valid8Client

with Valid8Client() as valid8:
    result = valid8.submit_non_delivery_proof({
        "proof": proof_dict,
        "payerSignature": signature,
    })
    print(result["id"], result["verificationUrl"])
```

Reused nonces return HTTP 409 with code `NONCE_REUSED` and raise `Valid8Error` with `.status_code` and `.code`.

## Error handling

```python
from valid8tion_x402 import Valid8Client, Valid8Error

try:
    with Valid8Client() as valid8:
        tier = valid8.check_vld8_tier("0x0000000000000000000000000000000000000001")
except Valid8Error as error:
    print(error.status_code, error.code, error)
```

## Boundaries

- Health is a timestamped observation. It is not proof of settlement or delivery.
- Missing data is not zero and an unscored agent is not automatically unsafe.
- The SDK never requests private keys or seed phrases.
- Paid access never changes an agent score, rank, or verdict.
- No internal assessment details are exposed by this SDK.

## Reference

- Valid8 product guide: https://quicksilveralgo.com/AGENTS.md
- OpenAPI: https://quicksilveralgo.com/openapi.json
- x402 facilitators: https://quicksilveralgo.com/valid8/facilitators
- Founding Genesis Operator Cohort: https://quicksilveralgo.com/valid8/operators
- $VLD8 utility tiers: https://quicksilveralgo.com/valid8/token
- Python SDK repository context: https://valid8tion.xyz
