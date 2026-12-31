import base64
import hashlib
import json
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from valid8tion_x402 import (
    HIRE_BUILDER_CODE_DATA_SUFFIX,
    HIRE_DISCLAIMER,
    HIRE_ROUTER_ALLOWLIST,
    HireAgentClient,
    LiveRecordClient,
    TradePermitGuardError,
    build_hire_permission,
    build_hire_permissions,
    canonicalize_jcs,
    compute_hire_switch_event_hash,
    compute_intent_hash,
    compute_permit_policy_hash,
    compute_state_hash,
    get_hire_assignments,
    get_hire_limits,
    hire_agent_auth_message,
    hire_tier_for_holder,
    minimum_out_for_reference,
    minimum_out_satisfies,
    summarize_hire_permission,
    tokens_needed_for_usd_ceiling,
    verify_hire_switch_event,
    with_hired_trade_permit,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test-fixtures"
SEED = bytes.fromhex("8f1c0e5d5a5b4c3d2e1f00112233445566778899aabbccddeeff001122334455")
PRIVATE = Ed25519PrivateKey.from_private_bytes(SEED)
PUBLIC_RAW = PRIVATE.public_key().public_bytes_raw()
KEY_ID = "v8clr_" + hashlib.sha256(PUBLIC_RAW).hexdigest()[:16]
PUBLIC = base64.urlsafe_b64encode(PUBLIC_RAW).rstrip(b"=").decode()
KEYS = [{"keyId": KEY_ID, "publicKey": PUBLIC}]

ACCOUNT = "0xaaa0000000000000000000000000000000000001"
AGENT_KEY = "0xbbb0000000000000000000000000000000000002"
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
WETH = "0x4200000000000000000000000000000000000006"
ROUTER = HIRE_ROUTER_ALLOWLIST[0]["address"]
NOW = 1793606598
STATE = {
    "address": WETH, "symbol": "WETH", "listed": True, "uiMultiplier": "1000000000000000000",
    "pendingMultiplier": None, "pendingEffectiveAt": None, "pausedFeatures": [], "policyIds": [],
    "oraclePaused": False, "feedPriceMicros": "3000000000", "feedUpdatedAt": NOW,
    "poolPriceMicros": "3000000000", "gapBps": 0, "session": "open", "asOf": NOW, "block": 76124633,
}


def sign_payload(unsigned):
    payload = dict(unsigned)
    payload["keyId"] = KEY_ID
    return {**payload, "signature": base64.urlsafe_b64encode(PRIVATE.sign(canonicalize_jcs(payload).encode("utf-8"))).rstrip(b"=").decode()}


class HireTests(unittest.TestCase):
    def setUp(self):
        self.raw = (FIXTURES / "hire" / "vectors.json").read_bytes()
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), "3464ef42f930a2e6839a5b4bfa5f721a74470ef8819334bf45b453bfa9762f97")
        self.vectors = json.loads(self.raw)
        self.assignment = {
            "hireId": "hire_" + "a" * 24, "listingId": "lst_" + "a" * 24, "account": ACCOUNT, "track": "crypto",
            "status": "active",
            "limits": {
                "lossLimitBps": 1000, "maxTradeUsdCents": 5000, "maxDailyUsdCents": 15000,
                "allowedTokens": [USDC, WETH], "delegatedValueUsdCents": 100000, "peakValueUsdCents": 100000,
                "currentValueUsdCents": 100000, "valueUpdatedAt": NOW,
            },
            "permission": self.vectors["permission"]["expected"],
            "permitPolicy": {"allowedTokens": [USDC, WETH], "maxTradeUsdCents": 5000, "maxDailyUsdCents": 15000},
            "nextPaymentAt": NOW + 86400, "graceUntil": None,
            "requirement": "Request a Valid8 trade permit before every trade.", "disclaimer": HIRE_DISCLAIMER,
        }
        self.request = {
            "recordId": "rec_" + "a" * 24, "sellToken": USDC, "buyToken": WETH,
            "sellAmountRaw": "10000000", "minBuyAmountRaw": "3000000000000000",
            "spender": ROUTER, "recipient": ACCOUNT,
            "policy": {"allowedTokens": [USDC, WETH], "maxTradeUsdCents": 5000, "maxDailyUsdCents": 15000},
        }

    def agent(self, assignments=None, calls=None):
        def fetch(method, url, headers, body, timeout):
            if calls is not None:
                calls.append({"url": url, "headers": dict(headers)})
            return 200, json.dumps({"ok": True, "assignments": [self.assignment] if assignments is None else assignments})

        return HireAgentClient(AGENT_KEY, lambda message: "0x" + "ab" * 65, fetch=fetch, now=lambda: NOW, nonce=lambda: "0123456789abcdef")

    def build_permit(self, overrides=None):
        unsigned = {
            "schema": "valid8.trade-permit.v1", "permitId": "pmt_" + "a" * 24, "chainId": 8453,
            "wallet": ACCOUNT, "recordId": self.request["recordId"],
            "intentHash": compute_intent_hash({**self.request, "wallet": ACCOUNT}),
            "policyHash": compute_permit_policy_hash(self.request["policy"]),
            "stateHash": compute_state_hash(STATE), "stateBlock": 76124633, "decision": "allow",
            "reasons": [], "mode": "enforce", "issuedAt": NOW, "expiresAt": NOW + 120,
        }
        if overrides:
            unsigned.update(overrides)
        return sign_payload(unsigned)

    def client(self, permit, calls=None, submissions=None, stop=None):
        def fetch(method, url, headers, body, timeout):
            if calls is not None:
                calls.append({"url": url, "method": method})
            if "/execution" in url:
                if submissions is not None:
                    submissions.append(url)
                if stop is not None:
                    stop.set()
                return 200, json.dumps({"ok": True, "execution": {"permitId": permit["permitId"]}, "replayed": False})
            if "/api/v1/trade-permits" in url:
                return 200, json.dumps({"permit": permit})
            return 200, json.dumps({"ok": True})

        return LiveRecordClient("https://valid8tion.xyz", fetch=fetch, retry_delay=0)

    def test_permission_vectors_match_site_objects(self):
        v = self.vectors
        built = build_hire_permission(v["permission"]["input"])
        self.assertEqual(built, v["permission"]["expected"])
        self.assertEqual(summarize_hire_permission(built), v["permission"]["summary"])
        multi = build_hire_permissions(v["permissions"]["input"])
        self.assertEqual(multi, v["permissions"]["expected"])
        self.assertIn("Not financial advice. Agents can lose money. Past results do not predict future results.", multi["disclaimer"])
        clamped = build_hire_permission({**v["permission"]["input"], "maxSlippageBps": 1})
        self.assertEqual(clamped["maxSlippageBps"], 10)
        clamped = build_hire_permission({**v["permission"]["input"], "maxSlippageBps": 9000})
        self.assertEqual(clamped["maxSlippageBps"], 500)
        with self.assertRaises(TypeError):
            build_hire_permission({**v["permission"]["input"], "account": "0x123"})
        with self.assertRaises(TypeError):
            build_hire_permission({**v["permission"]["input"], "maxTradeUsdCents": 0})
        with self.assertRaises(TypeError):
            build_hire_permissions({**v["permissions"]["input"], "agents": []})
        with self.assertRaises(TypeError):
            build_hire_permissions({**v["permissions"]["input"], "agents": [{"agentKey": AGENT_KEY}, {"agentKey": AGENT_KEY.upper().replace("0X", "0x")}]})
        self.assertEqual(minimum_out_for_reference(1_000_000, 100), 990_000)
        self.assertTrue(minimum_out_satisfies(1_000_000, 990_000, 100))
        self.assertFalse(minimum_out_satisfies(1_000_000, 989_999, 100))
        with self.assertRaises(TypeError):
            minimum_out_for_reference(-1, 100)

    def test_switch_event_vectors_and_rejections(self):
        for name, item in self.vectors["switchEvents"].items():
            event = item["expected"]
            self.assertEqual(verify_hire_switch_event(event, KEYS), {"valid": True, "reasons": [], "schema": "valid8.hire-switch.v1", "keyId": KEY_ID}, name)
            self.assertRegex(compute_hire_switch_event_hash(event), r"^[0-9a-f]{64}$")
        event = self.vectors["switchEvents"]["switched"]["expected"]
        self.assertTrue(verify_hire_switch_event(event, [PUBLIC])["valid"])
        self.assertIn("signature_invalid", verify_hire_switch_event({**event, "switchStatus": "not_required"}, KEYS)["reasons"])
        self.assertIn("schema_mismatch", verify_hire_switch_event({**event, "schema": "valid8.live-record.v1"}, KEYS)["reasons"])
        self.assertIn("unknown_field", verify_hire_switch_event({**event, "extra": 1}, KEYS)["reasons"])
        self.assertIn("wallet_malformed", verify_hire_switch_event({**event, "wallet": ACCOUNT.upper().replace("0X", "0x")}, KEYS)["reasons"])
        self.assertIn("seq_malformed", verify_hire_switch_event({**event, "seq": 0}, KEYS)["reasons"])
        self.assertIn("reasons_malformed", verify_hire_switch_event({**event, "reasons": ["NOT_A_REASON"]}, KEYS)["reasons"])
        self.assertIn("non_canonical", verify_hire_switch_event({**event, "at": 1.5}, KEYS)["reasons"])
        missing = dict(event)
        del missing["hireId"]
        self.assertIn("missing_field", verify_hire_switch_event(missing, KEYS)["reasons"])
        wrong = [{"keyId": "v8clr_0000000000000000", "publicKey": PUBLIC}]
        self.assertIn("key_id_mismatch", verify_hire_switch_event(event, wrong)["reasons"])
        self.assertFalse(verify_hire_switch_event(None, KEYS)["valid"])
        self.assertFalse(verify_hire_switch_event({**event, "switchTxHash": "0x1234"}, KEYS)["valid"])
        self.assertFalse(verify_hire_switch_event({**event, "reasons": ["LOSS_LIMIT"] * 100}, KEYS)["valid"])

    def test_agent_client_signs_requests(self):
        calls = []
        agent = self.agent(calls=calls)
        body = agent.get_hire_assignments()
        self.assertEqual(len(body["assignments"]), 1)
        limits = agent.get_hire_limits("hire_" + "a" * 24, ACCOUNT.upper().replace("0X", "0x"))
        self.assertTrue(limits["ok"])
        self.assertEqual(calls[0]["url"], "https://valid8tion.xyz/api/v1/hire/assignments")
        self.assertIn("/api/v1/hire/limits?hireId=hire_" + "a" * 24 + "&account=" + ACCOUNT, calls[1]["url"])
        for call in calls:
            self.assertEqual(call["headers"]["x-valid8-agent"], AGENT_KEY)
            self.assertEqual(call["headers"]["x-valid8-timestamp"], str(NOW))
            self.assertEqual(call["headers"]["x-valid8-nonce"], "0123456789abcdef")
            self.assertTrue(call["headers"]["x-valid8-signature"].startswith("0x"))
        self.assertEqual(
            hire_agent_auth_message(AGENT_KEY, NOW, "0123456789abcdef", "assignments"),
            "\n".join(["Valid8 Hire agent access", f"Agent: {AGENT_KEY}", "Scope: assignments", f"Timestamp: {NOW}", "Nonce: 0123456789abcdef"]),
        )
        plain = get_hire_assignments(AGENT_KEY, lambda m: "0x" + "cd" * 65, fetch=lambda *a: (200, json.dumps({"ok": True, "assignments": []})), now=lambda: NOW, nonce=lambda: "fedcba9876543210")
        self.assertEqual(plain["assignments"], [])
        plain_limits = get_hire_limits(AGENT_KEY, lambda m: "0x" + "cd" * 65, "hire_" + "a" * 24, fetch=lambda *a: (200, json.dumps({"ok": True})), now=lambda: NOW, nonce=lambda: "fedcba9876543210")
        self.assertTrue(plain_limits["ok"])
        with self.assertRaises(TypeError):
            HireAgentClient("0x123", lambda m: "0x00")
        with self.assertRaises(ValueError):
            HireAgentClient(AGENT_KEY, lambda m: "0x00", base_url="http://insecure.example")

    def test_hired_guard_signs_builder_code_and_submits(self):
        permit = self.build_permit()
        commission = {}
        submissions = []
        stop = threading.Event()
        client = self.client(permit, calls=commission.setdefault("calls", []), submissions=submissions, stop=stop)
        agent = self.agent()
        seen = []

        def sign(context):
            seen.append(context)
            return "0x" + "5" * 64

        result = with_hired_trade_permit(sign, {
            "client": client, "agent": agent, "account": ACCOUNT, "request": self.request,
            "mode": "enforce", "keys": KEYS, "now": NOW, "referenceOut": 3_000_000_000_000_000,
            "reader": lambda account, agent_key: True,
            "stateReader": lambda: STATE,
            "buildTransactions": lambda context: [{"to": ROUTER, "data": "0x12345678"}],
            "submitExecution": True,
        })
        self.assertTrue(result["signed"])
        self.assertEqual(result["permit"]["permitId"], permit["permitId"])
        self.assertEqual(result["transactions"][0]["data"], "0x12345678" + HIRE_BUILDER_CODE_DATA_SUFFIX[2:])
        self.assertEqual(result["transactions"][0]["dataSuffix"], HIRE_BUILDER_CODE_DATA_SUFFIX)
        self.assertEqual(seen[0]["transactions"][0]["dataSuffix"], HIRE_BUILDER_CODE_DATA_SUFFIX)
        stop.wait(1)
        self.assertEqual(len(submissions), 1)

    def test_hired_guard_refusals_and_shadow(self):
        permit = self.build_permit()
        client = self.client(permit)
        agent = self.agent()
        inactive_agent = self.agent(assignments=[])

        def sign(context):
            return "0x" + "6" * 64

        def options(**overrides):
            base = {"client": client, "agent": agent, "account": ACCOUNT, "request": self.request, "mode": "enforce", "keys": KEYS, "now": NOW}
            base.update(overrides)
            return base

        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(agent=inactive_agent))
        self.assertEqual(caught.exception.code, "INACTIVE_AGENT")
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(reader=lambda a, b: False))
        self.assertEqual(caught.exception.code, "INACTIVE_AGENT")
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(request={**self.request, "recipient": "0x" + "9" * 40}))
        self.assertEqual(caught.exception.code, "HIRE_LIMIT")
        self.assertIn("RECIPIENT_MISMATCH", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(request={**self.request, "minBuyAmountRaw": "0"}))
        self.assertIn("MIN_OUTPUT_REQUIRED", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(referenceOut=4_000_000_000_000_000, maxSlippageBps=100))
        self.assertIn("MIN_OUTPUT_REQUIRED", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(request={**self.request, "spender": "0x" + "1" * 40}))
        self.assertIn("SPENDER_NOT_ALLOWED", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(request={**self.request, "sellToken": "0x" + "2" * 40}))
        self.assertIn("TOKEN_NOT_ALLOWED", caught.exception.reasons)

        hold = self.build_permit({"decision": "hold", "reasons": ["GAP_EXCEEDED"]})
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(client=self.client(hold)))
        self.assertEqual(caught.exception.code, "PERMIT_HOLD")
        unknown = self.build_permit({"decision": "unknown", "reasons": ["FEED_MISSING"]})
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(client=self.client(unknown)))
        self.assertEqual(caught.exception.code, "PERMIT_UNKNOWN")
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(request={**self.request, "sellAmountRaw": "999"}))
        self.assertEqual(caught.exception.code, "VERIFICATION_FAILED")
        self.assertIn("INTENT_MISMATCH", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(stateReader=lambda: {**STATE, "pausedFeatures": ["TRANSFER"]}))
        self.assertEqual(caught.exception.code, "VERIFICATION_FAILED")
        self.assertIn("STATE_CHANGED", caught.exception.reasons)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(keys=[{"keyId": KEY_ID, "publicKey": "A" * 43}]))
        self.assertEqual(caught.exception.code, "VERIFICATION_FAILED")
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(now=NOW + 500))
        self.assertEqual(caught.exception.code, "VERIFICATION_FAILED")
        self.assertIn("EXPIRED", caught.exception.reasons)

        down = LiveRecordClient("https://valid8tion.xyz", fetch=lambda *a: (500, json.dumps({"error": "DOWN"})), retry_delay=0, max_retries=0)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_hired_trade_permit(sign, options(client=down))
        self.assertEqual(caught.exception.code, "NETWORK_ERROR")

        reports = []
        shadow = with_hired_trade_permit(sign, options(client=self.client(hold), mode="shadow", onReport=reports.append, submitExecution=False))
        self.assertTrue(shadow["signed"])
        self.assertEqual(reports[-1]["decision"], "hold")

        with self.assertRaises(TypeError):
            with_hired_trade_permit(sign, options(account="0x123"))
        with self.assertRaises(TypeError):
            with_hired_trade_permit(sign, options(mode="other"))
        with self.assertRaises(TypeError):
            with_hired_trade_permit(sign, options(keys=[]))
        with self.assertRaises(TypeError):
            with_hired_trade_permit(sign, options(buildTransactions=lambda c: [{"to": ROUTER}] * 101))
        with self.assertRaises(TypeError):
            with_hired_trade_permit(sign, options(buildTransactions=lambda c: [{"data": "0x"}]))
        with self.assertRaises(TypeError):
            with_hired_trade_permit(None, options())

    def test_tier_helper_matches_frozen_cases(self):
        for case in self.vectors["tiers"]["cases"]:
            item = case["input"]
            result = hire_tier_for_holder(
                item["balanceRaw"],
                item.get("priceUsdMicros"),
                item.get("minBalanceRaw"),
            )
            self.assertEqual(result, case["expected"], case["id"])
        self.assertEqual(tokens_needed_for_usd_ceiling(2500, 4000), 6250 * 10 ** 18)
        self.assertIsNone(tokens_needed_for_usd_ceiling(0, 4000))
        self.assertIsNone(tokens_needed_for_usd_ceiling(2500, 0))
        self.assertEqual(hire_tier_for_holder("0")["key"], "free")
        with self.assertRaises(TypeError):
            hire_tier_for_holder("-1")
        with self.assertRaises(TypeError):
            hire_tier_for_holder("1" * 100)
        with self.assertRaises(TypeError):
            hire_tier_for_holder(str(10_000 * 10 ** 18), "1" * 100)
        with self.assertRaises(TypeError):
            hire_tier_for_holder(str(10_000 * 10 ** 18), "0", "1.5")


if __name__ == "__main__":
    unittest.main()
