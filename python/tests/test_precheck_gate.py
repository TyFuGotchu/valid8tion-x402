import copy
import hashlib
import json
import random
import unittest
from pathlib import Path

from valid8tion_x402 import (
    PRECHECK_EXTENSION_KEY,
    PRECHECK_GATE_REASONS,
    RECEIPT_FIRST_V2_RESULT_CODES,
    attach_precheck_gate,
    create_precheck_gate,
    extract_precheck_receipt,
    get_precheck_extension,
    validate_extensions,
    verify_receipt_first_v2,
)

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test-fixtures"


class PrecheckGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (FIXTURES / "precheck-gate" / "vectors.json").read_bytes()
        assert hashlib.sha256(raw).hexdigest() == "c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867"
        cls.fixture = json.loads(raw.decode("utf-8"))

    def options(self, case, **overrides):
        cfg = case["gate"]
        options = {
            "mode": cfg.get("mode", "enforce"),
            "jwks": self.fixture["jwks"],
            "policy_object": cfg["policyObject"] if "policyObject" in cfg else self.fixture["policyObject"],
            "public_suffixes": self.fixture["publicSuffixes"],
            "now": lambda value=cfg["now"]: value,
            "requested_url": cfg["requestedUrl"],
        }
        if case["name"] == "clock_slightly_before_checkedAt_allowed":
            options["clock_skew_seconds"] = 60
        if "acceptedKeys" in cfg:
            options["accepted_keys"] = cfg["acceptedKeys"]
        options.update(overrides)
        return options

    def test_54_gate_vectors(self):
        for case in self.fixture["cases"]:
            gate = create_precheck_gate(self.options(case))
            decision = gate.check(case["context"])
            self.assertEqual(decision["code"], case["expect"], case["name"])
            self.assertEqual(decision["reason"], case["expect"], case["name"])
            hook_result = gate.on_before_verify(case["context"])
            if decision["mode"] == "shadow":
                self.assertTrue(decision["allowed"], case["name"])
                self.assertFalse(decision["blocked"], case["name"])
                self.assertIsNone(hook_result, case["name"])
            elif case["expect"] == "BOUND":
                self.assertTrue(decision["allowed"], case["name"])
                self.assertFalse(decision["blocked"], case["name"])
                self.assertIsNone(hook_result, case["name"])
            else:
                self.assertFalse(decision["allowed"], case["name"])
                self.assertTrue(decision["blocked"], case["name"])
                self.assertEqual(hook_result["abort"], True, case["name"])
                self.assertEqual(hook_result["reason"], case["expect"], case["name"])
            self.assertIn(decision["code"], PRECHECK_GATE_REASONS + RECEIPT_FIRST_V2_RESULT_CODES)

    def test_139_suite_cases_through_gate(self):
        cases = []
        for name in ("vectors.json", "buyer_list.json", "policy_fetch.json"):
            cases.extend(json.loads((FIXTURES / "receipt-first" / name).read_text(encoding="utf-8"))["cases"])
        self.assertEqual(len(cases), 139)
        gate_expectations = {
            "settled_at_minus_infinite": "BOUND",
            "list_is_a_string": "GATE_ERROR",
            "list_is_a_number": "GATE_ERROR",
            "list_is_true": "GATE_ERROR",
            "list_is_an_object": "GATE_ERROR",
            "settled_at_is_a_word": "GATE_ERROR",
            "settled_at_is_a_string": "BOUND",
            "settled_at_is_null": "OUTSIDE_RECEIPT_WINDOW",
            "context_without_settledAt": "GATE_ERROR",
            "context_before_receipt": "GATE_ERROR",
            "context_without_accepted": "TERMS_MISMATCH",
            "context_without_authorization": "NONCE_NOT_RECEIPT_DIGEST",
            "context_without_requestedUrl": "MISSING_URL",
            "context_without_jwks": "KEY_NOT_PUBLISHED",
            "context_without_policyObject": "POLICY_UNAVAILABLE",
            "context_without_publicSuffixes": "BOUND",
            "requested_url_is_null": "MISSING_URL",
        }

        def clock_value(case):
            if "settledAt" not in case:
                return float("nan")
            value = case["settledAt"]
            if value is None:
                return 0.0
            if isinstance(value, bool):
                return 1.0
            if isinstance(value, (int, float)):
                return float(value)
            if isinstance(value, str):
                try:
                    return float(value)
                except ValueError:
                    return float("nan")
            return float("nan")

        for case in cases:
            accepted = case.get("accepted")
            context = {
                "paymentPayload": {
                    "x402Version": 2,
                    "accepted": accepted,
                    "payload": {"authorization": case.get("authorization")},
                    "resource": {"url": case.get("requestedUrl")},
                    "extensions": {"precheck": {"info": {"receipt": case.get("receipt")}}},
                },
                "requirements": accepted,
                "declaredExtensions": {},
                "transportContext": {},
            }
            options = {
                "mode": "enforce",
                "jwks": case.get("jwks"),
                "public_suffixes": case.get("publicSuffixes"),
                "now": lambda value=clock_value(case): value,
                "requested_url": case.get("requestedUrl"),
                **({"policy_body": case["policyBody"]} if "policyBody" in case else {"policy_object": case.get("policyObject")}),
            }
            if "acceptedKeys" in case:
                options["accepted_keys"] = case["acceptedKeys"]
            decision = create_precheck_gate(options).check(context)
            expected = gate_expectations.get(case["name"], case["expect"])
            self.assertEqual(decision["code"], expected, case["name"])

    def test_helpers_and_attach(self):
        context = self.fixture["cases"][0]["context"]
        extensions = context["paymentPayload"]["extensions"]
        receipt = extensions["precheck"]["info"]["receipt"]
        self.assertEqual(extract_precheck_receipt(extensions), receipt)
        self.assertEqual(get_precheck_extension(extensions), extensions["precheck"])
        self.assertEqual(validate_extensions({}, context["paymentPayload"]), {"valid": True})
        self.assertIsNone(extract_precheck_receipt(None))

        calls = []

        class Server:
            def onBeforeVerify(self, hook):
                calls.append("verify")

            def onBeforeSettle(self, hook):
                calls.append("settle")

        server = attach_precheck_gate(Server(), self.options(self.fixture["cases"][0]))
        self.assertEqual(sorted(calls), ["settle", "verify"])
        self.assertTrue(hasattr(server, "precheckGate"))

    def test_default_clock_and_config_errors(self):
        case = self.fixture["cases"][0]
        checked_at = case["context"]["paymentPayload"]["extensions"]["precheck"]["info"]["receipt"]["checkedAt"]
        options = self.options(case)
        options.pop("now")
        options["clock"] = lambda: checked_at - 1
        self.assertEqual(create_precheck_gate(options).check(case["context"])["code"], "OUTSIDE_RECEIPT_WINDOW")
        options["clock_skew_seconds"] = 60
        self.assertEqual(create_precheck_gate(options).check(case["context"])["code"], "BOUND")
        bad = create_precheck_gate({"mode": "bogus"})
        decision = bad.check(case["context"])
        self.assertEqual(decision["code"], "GATE_ERROR")
        self.assertTrue(decision["blocked"])
        shadow = create_precheck_gate({"mode": "shadow", "onDecision": "bad"})
        shadow_decision = shadow.check(case["context"])
        self.assertEqual(shadow_decision["code"], "GATE_ERROR")
        self.assertTrue(shadow_decision["allowed"])

        class Hostile:
            @property
            def mode(self):
                raise RuntimeError("boom")

        hostile_gate = create_precheck_gate(Hostile())
        self.assertEqual(hostile_gate.check(case["context"])["code"], "GATE_ERROR")

    def test_non_finite_clock(self):
        case = self.fixture["cases"][0]
        gate = create_precheck_gate(self.options(case, now=lambda: float("-inf")))
        negative = gate.check(case["context"])
        self.assertEqual(negative["code"], "BOUND")
        self.assertTrue(negative["allowed"])
        self.assertFalse(negative["blocked"])
        gate = create_precheck_gate(self.options(case, now=lambda: float("inf")))
        positive = gate.check(case["context"])
        self.assertEqual(positive["code"], "OUTSIDE_RECEIPT_WINDOW")
        self.assertFalse(positive["allowed"])
        self.assertTrue(positive["blocked"])
        gate = create_precheck_gate(self.options(case, now=lambda: float("nan")))
        self.assertEqual(gate.check(case["context"])["code"], "GATE_ERROR")

    def test_policy_resolver_failure_and_shadow(self):
        case = self.fixture["cases"][0]
        options = self.options(case)
        options.pop("policy_object")
        options["resolve_policy"] = lambda context: (_ for _ in ()).throw(RuntimeError("down"))
        enforce = create_precheck_gate(options).check(case["context"])
        self.assertEqual(enforce["code"], "POLICY_UNAVAILABLE")
        self.assertTrue(enforce["blocked"])
        options["mode"] = "shadow"
        shadow = create_precheck_gate(options).check(case["context"])
        self.assertEqual(shadow["code"], "POLICY_UNAVAILABLE")
        self.assertTrue(shadow["allowed"])
        self.assertFalse(shadow["blocked"])

    def test_1000_option_and_context_mutations_no_exception(self):
        case = self.fixture["cases"][0]
        rng = random.Random(0xC0FFEE)
        values = [None, True, False, 0, 1, -1, 1.5, float("nan"), "", "x", [], [1], {}, {"a": 1}]
        for index in range(1000):
            context = copy.deepcopy(case["context"])
            options = self.options(case)
            if index % 3 == 0:
                options[rng.choice(["jwks", "policy_object", "public_suffixes", "accepted_keys", "now", "clock_skew_seconds", "requested_url", "on_decision", "mode"])] = rng.choice(values + [lambda: "x"])
            elif index % 3 == 1:
                context[rng.choice(["paymentPayload", "requirements", "phase", "requestedUrl", "url", "resource"])] = rng.choice(values)
            else:
                context["paymentPayload"]["extensions"]["precheck"] = rng.choice(values)
            try:
                gate = create_precheck_gate(options)
                decision = gate.check(context)
                self.assertIn("code", decision)
                if gate.mode == "shadow":
                    self.assertTrue(decision["allowed"])
                elif decision["code"] == "BOUND":
                    self.assertTrue(decision["allowed"])
                else:
                    self.assertFalse(decision["allowed"])
            except Exception as exc:  # pragma: no cover
                self.fail("gate raised at %d: %r" % (index, exc))


if __name__ == "__main__":
    unittest.main()
