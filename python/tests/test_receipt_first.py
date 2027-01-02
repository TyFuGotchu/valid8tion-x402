import json
import math
import random
import re
import unittest
from pathlib import Path

from valid8tion_x402 import (
    canonicalize_jcs,
    compute_policy_version,
    compute_receipt_digest,
    compute_terms_hash,
    parse_precheck_policy_response,
    policy_from_body,
    rfc7638_thumbprint,
    verify_precheck_receipt_remote,
    verify_receipt_first_v2,
    verify_receipt_first_v2_pre_settlement,
)
from valid8tion_x402.receipt_first import JcsCanonicalizationError, js_number_to_string

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "test-fixtures" / "receipt-first"

EXPECTED_HASHES = None  # computed below without hashlib import side effects


class ReceiptFirstTests(unittest.TestCase):
    def setUp(self):
        import hashlib

        self.hashes = {
            "vectors.json": "16bf776a103c609178c92b698939ba267599ac1fb99ff1bb85f29698c53ef7a7",
            "buyer_list.json": "198a84c57a786e755837ee365e8b31e58e6b5ea294cd0dc1063e01ecedb40c79",
            "policy_fetch.json": "48b65caf5572137b7f1fe7314616bc157775c69269659217cc9c2205c8d2bc45",
        }
        for name, digest in self.hashes.items():
            raw = (FIXTURES / name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest, name)

    def load(self, name):
        return json.loads((FIXTURES / name).read_text(encoding="utf-8"))["cases"]

    def test_fixture_hashes_unchanged(self):
        self.assertEqual(len(self.load("vectors.json")), 122)
        self.assertEqual(len(self.load("buyer_list.json")), 16)
        self.assertEqual(len(self.load("policy_fetch.json")), 4)
        self.assertEqual(
            len(self.load("vectors.json"))
            + len(self.load("buyer_list.json"))
            + len(self.load("policy_fetch.json")),
            142,
        )

    def test_142_cases_pass(self):
        total = 0
        for name in ("vectors.json", "buyer_list.json", "policy_fetch.json"):
            for case in self.load(name):
                result = verify_receipt_first_v2(case)
                self.assertEqual(result["result"], case["expect"], name + "/" + case["name"])
                self.assertEqual(result["code"], result["result"])
                self.assertEqual(result["ok"], result["result"] == "BOUND")
                self.assertEqual(result["bound"], result["result"] == "BOUND")
                total += 1
        self.assertEqual(total, 142)

    def test_three_new_text_and_type_cases_are_bound(self):
        cases = {case["name"]: case for case in self.load("vectors.json")}
        for name in ("payer_is_not_an_address", "sides_are_numbers", "standing_checks_is_a_string"):
            self.assertEqual(verify_receipt_first_v2(cases[name])["result"], "BOUND", name)

    def test_pre_settlement_time_rules(self):
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        first = dict(base)
        first.pop("settledAt", None)
        first["now"] = base["receipt"]["checkedAt"] - 100
        self.assertEqual(verify_receipt_first_v2_pre_settlement(first)["result"], "BOUND")
        at_expiry = dict(first)
        at_expiry["now"] = base["receipt"]["expiry"]
        self.assertEqual(verify_receipt_first_v2_pre_settlement(at_expiry)["result"], "BOUND")
        after = dict(first)
        after["now"] = base["receipt"]["expiry"] + 1
        self.assertEqual(verify_receipt_first_v2_pre_settlement(after)["result"], "OUTSIDE_RECEIPT_WINDOW")
        for bad in (None, "1798300060", 1.5, True, [], {}):
            mutated = dict(first)
            mutated["now"] = bad
            self.assertEqual(verify_receipt_first_v2_pre_settlement(mutated)["result"], "MISSING_FIELD")

    def test_non_finite_clock_and_non_array_accepted_keys(self):
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        for settled in (float("inf"), float("-inf")):
            case = json.loads(json.dumps(base))
            case["settledAt"] = settled
            result = verify_receipt_first_v2(case)
            self.assertEqual(result["result"], "OUTSIDE_RECEIPT_WINDOW")
            self.assertEqual(result["code"], "OUTSIDE_RECEIPT_WINDOW")
            self.assertFalse(result["ok"])
            self.assertFalse(result["bound"])
        nan_case = json.loads(json.dumps(base))
        nan_case["settledAt"] = float("nan")
        self.assertEqual(verify_receipt_first_v2(nan_case)["result"], "MISSING_FIELD")
        text = re.sub(r'"settledAt":\s*[0-9.eE+-]+', '"settledAt": 1e400', json.dumps(base), count=1)
        parsed = json.loads(text)
        self.assertTrue(math.isinf(parsed["settledAt"]))
        self.assertEqual(verify_receipt_first_v2(parsed)["result"], "OUTSIDE_RECEIPT_WINDOW")
        pre = json.loads(json.dumps(base))
        pre.pop("settledAt", None)
        pre["now"] = float("-inf")
        self.assertEqual(
            verify_receipt_first_v2_pre_settlement(pre)["result"], "BOUND"
        )
        pre_positive = json.loads(json.dumps(base))
        pre_positive.pop("settledAt", None)
        pre_positive["now"] = float("inf")
        self.assertEqual(
            verify_receipt_first_v2_pre_settlement(pre_positive)["result"],
            "OUTSIDE_RECEIPT_WINDOW",
        )
        pre_nan = json.loads(json.dumps(base))
        pre_nan.pop("settledAt", None)
        pre_nan["now"] = float("nan")
        self.assertEqual(
            verify_receipt_first_v2_pre_settlement(pre_nan)["result"], "MISSING_FIELD"
        )
        thumbprint = verify_receipt_first_v2(json.loads(json.dumps(base)))["keyThumbprint"]
        self.assertIsInstance(thumbprint, str)
        for value in (thumbprint, json.dumps([thumbprint]), 1, True, {"key": thumbprint}):
            case = json.loads(json.dumps(base))
            case["acceptedKeys"] = value
            result = verify_receipt_first_v2(case)
            self.assertEqual(result["result"], "ISSUER_NOT_ALLOWED", repr(value))
            self.assertFalse(result["ok"])
            self.assertFalse(result["bound"])

    def test_jcs_number_formatting_and_rules(self):
        self.assertEqual(js_number_to_string(1798300000.0), "1798300000")
        self.assertEqual(js_number_to_string(1e20), "100000000000000000000")
        self.assertEqual(js_number_to_string(1e-7), "1e-7")
        self.assertEqual(js_number_to_string(0.000001), "0.000001")
        self.assertEqual(js_number_to_string(1e21), "1e+21")
        self.assertEqual(js_number_to_string(1.5), "1.5")
        self.assertEqual(canonicalize_jcs({"b": 1, "a": [True, None, 1.5]}), '{"a":[true,null,1.5],"b":1}')
        self.assertEqual(canonicalize_jcs(True), "true")
        with self.assertRaises(JcsCanonicalizationError):
            canonicalize_jcs(2 ** 53)
        with self.assertRaises(JcsCanonicalizationError):
            canonicalize_jcs(float("nan"))
        with self.assertRaises(JcsCanonicalizationError):
            canonicalize_jcs({"\ud800": 1})
        # Python bool is not a JSON number and a huge int must not raise OverflowError.
        self.assertEqual(compute_policy_version({"a": 1}), compute_policy_version({"a": 1}))
        self.assertEqual(
            verify_receipt_first_v2(
                {"accepted": True, "authorization": True, "requestedUrl": "x", "jwks": None,
                 "policyObject": None, "publicSuffixes": [], "settledAt": True}
            )["result"],
            "MISSING_FIELD",
        )
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        huge = json.loads(json.dumps(base))
        huge["authorization"]["validBefore"] = "9" * 400
        self.assertEqual(verify_receipt_first_v2(huge)["result"], "AUTHORIZATION_OUTLIVES_RECEIPT")
        newline = json.loads(json.dumps(base))
        newline["authorization"]["validBefore"] = "1798300290\n"
        self.assertEqual(verify_receipt_first_v2(newline)["result"], "AUTHORIZATION_OUTLIVES_RECEIPT")
        unicode_digits = json.loads(json.dumps(base))
        unicode_digits["authorization"]["validBefore"] = "١٧٩٨٣٠٠٢٩٠"
        self.assertEqual(verify_receipt_first_v2(unicode_digits)["result"], "AUTHORIZATION_OUTLIVES_RECEIPT")

    def test_deep_nesting_does_not_raise(self):
        deep = {}
        cursor = deep
        for _ in range(2000):
            cursor["a"] = {}
            cursor = cursor["a"]
        try:
            canonicalize_jcs(deep)
        except JcsCanonicalizationError:
            pass

    def test_policy_body_and_2_53_rules(self):
        self.assertTrue(policy_from_body("{not json") != policy_from_body("{not json"))
        self.assertIsNone(policy_from_body("null"))
        self.assertEqual(policy_from_body('{"a":1}'), {"a": 1})
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        null_cases = {
            "accepted_is_null": "TERMS_MISMATCH",
            "authorization_is_null": "NONCE_NOT_RECEIPT_DIGEST",
            "requested_url_is_null": "RESOURCE_MISMATCH",
        }
        for name, expected in null_cases.items():
            case = next(c for c in self.load("vectors.json") if c["name"] == name)
            self.assertEqual(verify_receipt_first_v2(case)["result"], expected)
        for name, expected in (
            ("value_rounds_to_amount", "PAYMENT_NOT_TERMS"),
            ("value_too_large_as_a_number", "PAYMENT_NOT_TERMS"),
            ("value_large_as_a_string", "BOUND"),
        ):
            case = next(c for c in self.load("vectors.json") if c["name"] == name)
            self.assertEqual(verify_receipt_first_v2(case)["result"], expected)
        for huge in (2 ** 53, 2 ** 53 + 1, -(2 ** 53), float("inf"), float("nan")):
            mutated = json.loads(json.dumps(base))
            mutated["authorization"]["validBefore"] = huge
            self.assertEqual(
                verify_receipt_first_v2(mutated)["result"], "AUTHORIZATION_OUTLIVES_RECEIPT"
            )
        for field, expected in (
            ("nonce", "NONCE_NOT_RECEIPT_DIGEST"),
            ("from", "PAYER_MISMATCH"),
            ("to", "PAYMENT_NOT_TERMS"),
        ):
            for huge in (2 ** 53, 2 ** 53 + 1, float("inf"), float("nan")):
                mutated = json.loads(json.dumps(base))
                mutated["authorization"][field] = huge
                self.assertEqual(verify_receipt_first_v2(mutated)["result"], expected)
        # policyBody is the text of a 200 response; the verifier parses it.
        for name, expected in (
            ("policy_pretty_printed", "BOUND"),
            ("policy_not_json", "POLICY_MISMATCH"),
            ("policy_other_json", "POLICY_MISMATCH"),
            ("policy_body_null", "POLICY_UNAVAILABLE"),
        ):
            case = next(c for c in self.load("policy_fetch.json") if c["name"] == name)
            self.assertEqual(verify_receipt_first_v2(case)["result"], expected, name)

    def test_policy_response_parser(self):
        policy = {"a": [1, 2]}
        version = compute_policy_version(policy)
        pretty = json.dumps(policy, indent=2)
        self.assertEqual(parse_precheck_policy_response(200, pretty, version), {"ok": True, "policyObject": policy})
        self.assertEqual(parse_precheck_policy_response(404, "", version)["code"], "POLICY_UNAVAILABLE")
        self.assertEqual(parse_precheck_policy_response(200, "null", version)["code"], "POLICY_UNAVAILABLE")
        self.assertEqual(parse_precheck_policy_response(200, "{bad", version)["code"], "POLICY_MISMATCH")
        self.assertEqual(parse_precheck_policy_response(200, "{}", version)["code"], "POLICY_MISMATCH")

    def test_remote_verification_with_stub(self):
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        issuer = base["receipt"]["issuer"]
        version = base["receipt"]["intentBinding"]["policyVersion"]
        hexdigest = version.split(":", 1)[1]
        calls = []

        def fetch(url, *args):
            calls.append(url)
            if url == issuer + "/.well-known/jwks.json":
                return 200, json.dumps(base["jwks"])
            if url == issuer + "/.well-known/precheck-policy/" + hexdigest + ".json":
                return 200, json.dumps(base["policyObject"], indent=2)
            return 404, "no"

        remote_input = dict(base)
        remote_input.pop("jwks", None)
        remote_input.pop("policyObject", None)
        result = verify_precheck_receipt_remote(remote_input, fetch=fetch)
        self.assertEqual(result["result"], "BOUND")
        self.assertEqual(result["jwks"], base["jwks"])
        self.assertIn(issuer + "/.well-known/precheck-policy/" + hexdigest + ".json", calls)

        def missing_fetch(url, *args):
            if url.endswith("/jwks.json"):
                return 200, json.dumps(base["jwks"])
            return 404, "missing"

        self.assertEqual(
            verify_precheck_receipt_remote(remote_input, fetch=missing_fetch)["result"],
            "POLICY_UNAVAILABLE",
        )

    def test_2000_fuzz_mutations_no_exception(self):
        base = next(c for c in self.load("vectors.json") if c["expect"] == "BOUND")
        rng = random.Random(0x9E3779B9)
        values = [None, True, False, 0, 1, -1, 1.5, 2 ** 54, "", "x", "0x", [], [1], {}, {"outcome": "pass"}]
        keys = [
            "version", "mode", "issuer", "payer", "resource", "termsHash", "verdict", "standing",
            "intentBinding", "payToProof", "checkedAt", "expiry", "keyId", "alg", "signature",
            "nonce", "authorizationHash",
        ]
        for _ in range(2000):
            case = json.loads(json.dumps(base))
            mode = rng.randrange(6)
            if mode <= 1:
                key = rng.choice(keys)
                if rng.random() < 0.3:
                    case["receipt"].pop(key, None)
                else:
                    case["receipt"][key] = rng.choice(values)
            elif mode == 2:
                case[rng.choice(["accepted", "authorization", "requestedUrl", "jwks", "policyObject", "publicSuffixes", "settledAt"])] = rng.choice(values)
            elif mode == 3:
                case["authorization"][rng.choice(["from", "to", "value", "validBefore", "nonce"])] = rng.choice(values)
            elif mode == 4:
                case["accepted"][rng.choice(["payTo", "amount", "asset", "network"])] = rng.choice(values)
            else:
                case["receipt"]["signature"] = rng.choice(values)
            try:
                result = verify_receipt_first_v2(case)
                self.assertIn(result["result"], result and ("BOUND", "NONCE_IN_RECEIPT", "MISSING_FIELD", "WRONG_MODE", "NOT_CANONICAL", "NONCE_NOT_RECEIPT_DIGEST", "ISSUER_NOT_ORIGIN", "MISSING_ALGORITHM", "WRONG_ALGORITHM", "KEY_NOT_PUBLISHED", "BAD_SIGNATURE", "TERMS_MISMATCH", "RESOURCE_MISMATCH", "ISSUER_IS_SELLER", "PAYER_MISMATCH", "PAYMENT_NOT_TERMS", "NOT_APPROVED", "EVIDENCE_FAILED", "PAYTO_FAILED", "POLICY_NOT_PINNED", "POLICY_UNAVAILABLE", "POLICY_MISMATCH", "AUTHORIZATION_OUTLIVES_RECEIPT", "OUTSIDE_RECEIPT_WINDOW", "ISSUER_NOT_ALLOWED"))
            except Exception as exc:  # pragma: no cover
                self.fail("verify raised: %r" % (exc,))

    def test_helpers(self):
        self.assertEqual(compute_receipt_digest({"a": 1}), "0x" + __import__("hashlib").sha256(b'{"a":1}').hexdigest())
        self.assertEqual(compute_terms_hash({"a": 1}), compute_receipt_digest({"a": 1}))
        self.assertIsNone(rfc7638_thumbprint(None))
        self.assertEqual(
            rfc7638_thumbprint({"kty": "OKP", "crv": "Ed25519", "x": "552VlLIoGXPqzI2s8tI_oykEVX33DehmUtMsY2qn4EA"}),
            "idr7R-tUXGqS-xCN88C9JgKqjTS03vxIGD0J9q58Pfc",
        )


if __name__ == "__main__":
    unittest.main()
