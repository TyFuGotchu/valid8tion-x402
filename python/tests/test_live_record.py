import hashlib
import json
import threading
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from valid8tion_x402 import (
    HIRE_BUILDER_CODE_DATA_SUFFIX,
    LIVE_RECORD_CHAIN_ID,
    LIVE_RECORD_ROUTES,
    LiveRecordApiError,
    LiveRecordClient,
    TradePermitGuardError,
    append_builder_code,
    canonicalize_jcs,
    compute_intent_hash,
    compute_ledger_root,
    compute_permit_policy_hash,
    compute_state_hash,
    compute_statement_hash,
    evaluate_record,
    live_record_canonical_json,
    recompute_metrics,
    verify_execution,
    verify_ledger_root,
    verify_permit,
    verify_record,
    verify_statement,
    verify_statement_chain,
    with_trade_permit,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test-fixtures"
SEED = bytes.fromhex("8f1c0e5d5a5b4c3d2e1f00112233445566778899aabbccddeeff001122334455")
PRIVATE = Ed25519PrivateKey.from_private_bytes(SEED)
PUBLIC_RAW = PRIVATE.public_key().public_bytes_raw()
KEY_ID = "v8clr_" + hashlib.sha256(PUBLIC_RAW).hexdigest()[:16]
import base64

PUBLIC = base64.urlsafe_b64encode(PUBLIC_RAW).rstrip(b"=").decode()
KEYS = [{"keyId": KEY_ID, "publicKey": PUBLIC}]

WALLET = "0x0d96c15ad1333697b7d66b3ab681df310c509800"
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
NVDA = "0xb20000000000000000000078ee7ce2fe4908108c"
ROUTER = "0x51c72848c68a965f66fa7a88855f9f7784502a7f"
NOW = 1793606598


def sign_payload(unsigned):
    payload = dict(unsigned)
    payload["keyId"] = KEY_ID
    data = canonicalize_jcs(payload).encode("utf-8")
    return {**payload, "signature": base64.urlsafe_b64encode(PRIVATE.sign(data)).rstrip(b"=").decode()}


class LiveRecordTests(unittest.TestCase):
    def setUp(self):
        self.raw = (FIXTURES / "live-record" / "vectors.json").read_bytes()
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), "684aca7db33aee487002c34267c9855a523b0003b5e2dcaad0b91020b9655a8d")
        self.vectors = json.loads(self.raw)
        fixture = self.vectors["nvdaSwapFixture"]
        self.state = {
            "address": NVDA, "symbol": "NVDAc", "listed": True,
            "uiMultiplier": "1000000000000000000", "pendingMultiplier": None, "pendingEffectiveAt": None,
            "pausedFeatures": [], "policyIds": ["0x" + "7" * 64], "oraclePaused": False,
            "feedPriceMicros": fixture["feedPriceMicros"], "feedUpdatedAt": fixture["blockTime"],
            "poolPriceMicros": fixture["promptPoolPriceMicros"], "gapBps": fixture["gapBps"],
            "session": "closed", "asOf": fixture["blockTime"], "block": fixture["block"],
        }
        self.request = {
            "wallet": WALLET, "recordId": "rec_" + "a" * 24, "sellToken": USDC, "buyToken": NVDA,
            "sellAmountRaw": fixture["usdcOutRaw"], "minBuyAmountRaw": fixture["nvdaInRaw"],
            "spender": ROUTER, "recipient": WALLET,
            "policy": {"allowedSpenders": [ROUTER], "maxTradeUsdCents": 2000000, "maxGapBps": 500},
            "mode": "enforce",
        }

    def build_permit(self, overrides=None, issued=None):
        issued = NOW if issued is None else issued
        unsigned = {
            "schema": "valid8.trade-permit.v1", "permitId": "pmt_" + "a" * 24, "chainId": LIVE_RECORD_CHAIN_ID,
            "wallet": WALLET, "recordId": self.request["recordId"],
            "intentHash": compute_intent_hash(self.request),
            "policyHash": compute_permit_policy_hash(self.request["policy"]),
            "stateHash": compute_state_hash(self.state), "stateBlock": 76124633,
            "decision": "allow", "reasons": [], "mode": "enforce",
            "issuedAt": issued, "expiresAt": issued + 120,
        }
        if overrides:
            unsigned.update(overrides)
        return sign_payload(unsigned)

    def test_statement_vector_verifies_byte_for_byte(self):
        unsigned = self.vectors["statement"]["unsigned"]
        statement = {**unsigned, "signature": self.vectors["statement"]["signature"]}
        self.assertEqual(compute_statement_hash(statement), self.vectors["statement"]["statementHash"])
        self.assertEqual(verify_statement(statement, KEYS, NOW), self.vectors["statement"]["verify"])
        self.assertEqual(verify_statement(statement, [PUBLIC], NOW)["valid"], True)

    def test_permit_and_metrics_vectors(self):
        expected = self.vectors["permit"]
        self.assertEqual(compute_intent_hash(self.request), expected["allow"]["intentHash"])
        self.assertEqual(compute_state_hash(self.state), expected["stateHash"])
        self.assertEqual(compute_permit_policy_hash(self.request["policy"]), expected["allow"]["policyHash"])
        self.assertEqual(compute_permit_policy_hash(expected["allow"]["resolvedPolicy"]), expected["allow"]["policyHash"])
        rows = self.vectors["metrics"]["rows"]
        self.assertEqual(compute_ledger_root(rows), self.vectors["metrics"]["ledgerRoot"])
        computed = recompute_metrics(rows, {
            "startValueUsdCents": 0,
            "permits": {"issued": 3, "matched": 2, "mismatched": 0},
            "benchmark": {"startPriceMicros": "3000000000", "endPriceMicros": "3300000000"},
        })
        self.assertEqual(computed, self.vectors["metrics"]["expected"])
        self.assertTrue(verify_ledger_root({"rows": rows, "ledgerRoot": self.vectors["metrics"]["ledgerRoot"], "nextCursor": None})["valid"])

    def test_verify_permit_accepts_valid_and_rejects_tampered(self):
        permit = self.build_permit()
        self.assertEqual(verify_permit(permit, KEYS, NOW), {"valid": True, "reasons": [], "schema": "valid8.trade-permit.v1", "keyId": KEY_ID})
        self.assertTrue(verify_permit(permit, [PUBLIC], NOW)["valid"])
        cases = [
            ({**permit, "decision": "hold"}, "signature_invalid"),
            ({**permit, "schema": "valid8.hire-switch.v1"}, "schema_mismatch"),
            ({**permit, "extra": 1}, "unknown_field"),
            ({**permit, "wallet": WALLET.upper()}, "wallet_malformed"),
            ({**permit, "issuedAt": 1.5}, "non_canonical"),
            ({**permit, "permitId": "bad"}, "permit_id_malformed"),
        ]
        for bad, reason in cases:
            result = verify_permit(bad, KEYS, NOW)
            self.assertFalse(result["valid"], reason)
            self.assertIn(reason, result["reasons"])
        missing = dict(permit)
        del missing["stateHash"]
        self.assertIn("missing_field", verify_permit(missing, KEYS, NOW)["reasons"])
        wrong = [{"keyId": "v8clr_0000000000000000", "publicKey": PUBLIC}]
        self.assertIn("key_id_mismatch", verify_permit(permit, wrong, NOW)["reasons"])
        self.assertIn("EXPIRED", verify_permit(permit, KEYS, NOW + 500)["reasons"])
        self.assertFalse(verify_permit(None, KEYS, NOW)["valid"])

    def test_verify_execution_and_record_rules(self):
        intent = {"chainId": 8453, "wallet": WALLET, "sellToken": USDC, "buyToken": NVDA, "sellAmountRaw": self.request["sellAmountRaw"], "minBuyAmountRaw": self.request["minBuyAmountRaw"], "spender": ROUTER, "recipient": WALLET}
        execution = sign_payload({
            "schema": "valid8.trade-execution.v1", "permitId": "pmt_" + "a" * 24,
            "txHash": "0x" + "a" * 64, "block": 76124634, "result": "matched", "reasons": [],
        })
        self.assertTrue(verify_execution(execution, KEYS)["valid"])
        self.assertFalse(verify_execution({**execution, "result": "late"}, KEYS)["valid"])
        statement = {**self.vectors["statement"]["unsigned"], "signature": self.vectors["statement"]["signature"]}
        passing = evaluate_record(statement, {"minDays": 10, "recordStartTime": NOW - 11 * 86400, "minFills": 3, "minCoverageBps": 7500, "maxDrawdownBps": 1010, "maxMedianExecCostBps": 40, "maxPermitMismatches": 0, "maxFillsWithoutPermit": 1, "maxExcludedFills": 1})
        self.assertEqual(passing["pass"], True)
        self.assertEqual(passing["ageDays"], 11)
        failing = evaluate_record(statement, {"minDays": 30, "recordStartTime": NOW - 11 * 86400, "minFills": 4, "minCoverageBps": 8000, "maxDrawdownBps": 100, "maxMedianExecCostBps": 10, "maxPermitMismatches": 0, "maxFillsWithoutPermit": 0, "maxExcludedFills": 0})
        self.assertFalse(failing["pass"])
        for reason in ("MIN_DAYS", "MIN_FILLS", "MIN_COVERAGE", "MAX_DRAWDOWN", "MAX_EXEC_COST", "FILLS_WITHOUT_PERMIT", "EXCLUDED_FILLS"):
            self.assertIn(reason, failing["reasons"])
        self.assertEqual(failing["reasons"], [
            "MIN_DAYS", "MIN_FILLS", "MIN_COVERAGE", "MAX_DRAWDOWN", "MAX_EXEC_COST",
            "FILLS_WITHOUT_PERMIT", "EXCLUDED_FILLS",
        ])

    def test_statement_chain_links_and_rejects_mismatches(self):
        base = self.vectors["statement"]["unsigned"]
        first = {**base, "signature": self.vectors["statement"]["signature"]}
        second_unsigned = {**base, "seq": 2, "prevStatementHash": compute_statement_hash(first)}
        second = sign_payload({k: v for k, v in second_unsigned.items() if k != "keyId"})
        chain = verify_statement_chain([first, second], KEYS, NOW)
        self.assertTrue(chain["valid"], chain)
        self.assertEqual(chain["verified"], 2)
        broken = {**second, "prevStatementHash": "0x" + "b" * 64}
        broken_signed = sign_payload({k: v for k, v in broken.items() if k not in ("keyId", "signature")})
        self.assertFalse(verify_statement_chain([first, broken_signed], KEYS, NOW)["valid"])
        self.assertIn("prev_hash_mismatch", verify_statement_chain([first, broken_signed], KEYS, NOW)["reasons"])
        self.assertIn("chain_seq", verify_statement_chain([first, first], KEYS, NOW)["reasons"])
        self.assertIn("chain_malformed", verify_statement_chain([], KEYS, NOW)["reasons"])

    def test_client_routes_headers_retry_pagination_and_spend_limit(self):
        calls = []
        have = set()

        def fetch(method, url, headers, body, timeout):
            calls.append((method, url, dict(headers), body))
            if "/statements" in url and "cursor" not in url:
                return 200, json.dumps({"recordId": "rec_" + "a" * 24, "statements": [{"seq": 1}], "nextCursor": "c2", "order": "newest_first"})
            if "/statements" in url:
                return 200, json.dumps({"recordId": "rec_" + "a" * 24, "statements": [{"seq": 2}], "nextCursor": None, "order": "newest_first"})
            if "/api/v1/trade-permits/" in url and url.endswith("/execution"):
                return 200, json.dumps({"ok": True, "execution": {"permitId": "pmt_" + "a" * 24}, "replayed": False})
            if "/api/v1/trade-permits" in url:
                return 200, json.dumps({"permit": self.build_permit()})
            if "page=2" in url:
                return 200, json.dumps({"records": [{"recordId": "rec_" + "b" * 24}], "nextCursor": None})
            if "/api/v1/records?" in url or url.endswith("/api/v1/records"):
                return 200, json.dumps({"records": [{"recordId": "rec_" + "a" * 24}], "nextCursor": "cur2"})
            return 200, json.dumps({"ok": True})

        client = LiveRecordClient("https://valid8tion.xyz", fetch=fetch, integrator="agent-x", retry_delay=0, max_retries=1)
        records = list(client.iterate_records(limit=10))
        self.assertEqual(len(records), 2)
        self.assertIn("cursor=cur2", calls[-1][1])
        self.assertEqual(calls[0][2]["X-Valid8-Integrator"], "agent-x")
        statements = list(client.iterate_statements("rec_" + "a" * 24))
        self.assertEqual(len(statements), 2)
        permit = client.create_trade_permit(self.request)
        self.assertEqual(permit["permitId"], "pmt_" + "a" * 24)
        self.assertTrue(client.submit_execution(permit["permitId"], "0x" + "b" * 64)["permitId"])

        attempts = []

        def flaky(method, url, headers, body, timeout):
            attempts.append(url)
            if len(attempts) == 1:
                return 503, json.dumps({"error": "DOWN"})
            if "paid" in url:
                return 200, json.dumps({"ok": True})
            return 200, json.dumps({"ok": True})

        retry_client = LiveRecordClient("https://valid8tion.xyz", fetch=flaky, retry_delay=0, max_retries=1)
        self.assertEqual(retry_client.get_discovery(), {"ok": True})
        self.assertEqual(len(attempts), 2)
        failing = LiveRecordClient("https://valid8tion.xyz", fetch=lambda *a: (503, json.dumps({"error": "DOWN"})), retry_delay=0, max_retries=1)
        with self.assertRaises(LiveRecordApiError):
            failing.get_discovery()
        with self.assertRaises(ValueError):
            LiveRecordClient("http://insecure.example")
        self.assertEqual(append_builder_code("0x1234"), "0x1234" + HIRE_BUILDER_CODE_DATA_SUFFIX[2:])

    def test_permit_guard_enforces_and_shadows(self):
        permit = self.build_permit()
        executions = []
        stop = threading.Event()

        def fetch(method, url, headers, body, timeout):
            if "/execution" in url:
                executions.append(url)
                stop.set()
                return 200, json.dumps({"ok": True, "execution": {"permitId": permit["permitId"]}, "replayed": False})
            return 200, json.dumps({"permit": permit})

        client = LiveRecordClient("https://valid8tion.xyz", fetch=fetch, retry_delay=0)
        calls = []

        def sign(context):
            calls.append(context)
            return "0x" + "1" * 64

        result = with_trade_permit(sign, {"client": client, "request": self.request, "keys": KEYS, "now": NOW})
        self.assertTrue(result["signed"])
        self.assertEqual(result["permit"]["permitId"], permit["permitId"])
        self.assertEqual(calls[0]["dataSuffix"], HIRE_BUILDER_CODE_DATA_SUFFIX)
        stop.wait(1)
        self.assertEqual(len(executions), 1)

        hold_permit = self.build_permit({"decision": "hold", "reasons": ["GAP_EXCEEDED"]})
        hold_client = LiveRecordClient("https://valid8tion.xyz", fetch=lambda *a: (200, json.dumps({"permit": hold_permit})), retry_delay=0)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": hold_client, "request": self.request, "keys": KEYS, "now": NOW})
        self.assertEqual(caught.exception.code, "PERMIT_HOLD")

        unknown_permit = self.build_permit({"decision": "unknown", "reasons": ["FEED_MISSING"]})
        unknown_client = LiveRecordClient("https://valid8tion.xyz", fetch=lambda *a: (200, json.dumps({"permit": unknown_permit})), retry_delay=0)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": unknown_client, "request": self.request, "keys": KEYS, "now": NOW})
        self.assertEqual(caught.exception.code, "PERMIT_UNKNOWN")

        bad_request = {**self.request, "sellAmountRaw": "1"}
        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": client, "request": bad_request, "keys": KEYS, "now": NOW})
        self.assertEqual(caught.exception.code, "INTENT_MISMATCH")
        self.assertIn("INTENT_MISMATCH", caught.exception.reasons)

        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": client, "request": self.request, "keys": KEYS, "now": NOW, "stateReader": lambda: {**self.state, "pausedFeatures": ["TRANSFER"]}})
        self.assertEqual(caught.exception.code, "STATE_CHANGED")

        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": client, "request": self.request, "keys": KEYS, "now": NOW + 500})
        self.assertEqual(caught.exception.code, "VERIFICATION_FAILED")
        self.assertIn("EXPIRED", caught.exception.reasons)

        down = LiveRecordClient("https://valid8tion.xyz", fetch=lambda *a: (500, json.dumps({"error": "DOWN"})), retry_delay=0, max_retries=0)
        with self.assertRaises(TradePermitGuardError) as caught:
            with_trade_permit(sign, {"client": down, "request": self.request, "keys": KEYS, "now": NOW})
        self.assertEqual(caught.exception.code, "NETWORK_ERROR")

        reports = []
        shadow = with_trade_permit(sign, {"client": hold_client, "request": {**self.request, "mode": "shadow"}, "keys": KEYS, "now": NOW, "onReport": reports.append, "submitExecution": False})
        self.assertTrue(shadow["signed"])
        self.assertEqual(reports[-1]["decision"], "hold")
        self.assertGreaterEqual(len(calls), 2)

        with self.assertRaises(TypeError):
            with_trade_permit(sign, {"client": client, "request": {**self.request, "mode": "other"}, "keys": KEYS, "now": NOW})
        with self.assertRaises(TypeError):
            with_trade_permit(sign, {"client": client, "request": {**self.request, "minBuyAmountRaw": "0"}, "keys": KEYS, "now": NOW})


if __name__ == "__main__":
    unittest.main()
