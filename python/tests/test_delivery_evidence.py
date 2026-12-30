import copy
import hashlib
import json
import random
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from valid8tion_x402 import (
    DELIVERY_EVIDENCE_CODES,
    DELIVERY_EVIDENCE_SCHEMA,
    build_delivery_report_message,
    compute_delivery_evidence_digest,
    create_delivery_evidence,
    request_delivery_evidence,
    verify_delivery_evidence,
    verify_delivery_evidence_remote,
    verify_receipt_first_v2,
)

ROOT = Path(__file__).resolve().parents[2]
VECTORS = ROOT / "test-fixtures" / "delivery-evidence" / "vectors.json"
RAW = VECTORS.read_bytes()
FIXTURE = json.loads(RAW.decode("utf-8"))


def _signer():
    seed = bytes.fromhex(FIXTURE["keySeedHex"])
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    return private_key


def _sign(digest):
    return "0x" + _signer().sign(bytes.fromhex(digest[2:])).hex()


class DeliveryEvidenceTests(unittest.TestCase):
    def test_frozen_vectors_and_all_codes(self):
        self.assertEqual(
            hashlib.sha256(RAW).hexdigest(),
            "27c0bb4cc4ef1859dc8fbadba22effb3f1270424cc516d8b9900e4368a5a67b6",
        )
        covered = {case["expect"] for case in FIXTURE["cases"]}
        for code in DELIVERY_EVIDENCE_CODES:
            self.assertIn(code, covered)

    def test_verify_vectors(self):
        count = 0
        for case in FIXTURE["cases"]:
            if case["kind"] != "verify":
                continue
            result = verify_delivery_evidence(case["input"])
            self.assertEqual(result["result"], case["expect"], case["name"])
            self.assertEqual(result["valid"], result["result"] == "BOUND")
            count += 1
        self.assertGreater(count, 15)

    def test_create_vectors(self):
        for case in FIXTURE["cases"]:
            if case["kind"] != "create":
                continue
            signer = case["signer"]
            if signer == "valid":
                sign = lambda digest, unsigned: _sign(digest)
            elif signer == "short":
                sign = lambda digest, unsigned: "0x12"
            elif signer == "throws":
                def sign(digest, unsigned):
                    raise RuntimeError("no key")
            else:
                sign = None
            result = create_delivery_evidence(case["fields"], {"sign": sign})
            got = "ok" if result.get("ok") else result.get("code")
            self.assertEqual(got, case["expect"], case["name"])
            if result.get("ok"):
                self.assertEqual(result["evidence"]["schema"], DELIVERY_EVIDENCE_SCHEMA)
                self.assertEqual(compute_delivery_evidence_digest(result["evidence"]), result["evidenceDigest"])

    def test_mode1_and_evidence_are_distinct(self):
        result = verify_delivery_evidence({
            "evidence": FIXTURE["receipt"],
            "receipt": FIXTURE["receipt"],
            "accepted": FIXTURE["accepted"],
            "jwks": FIXTURE["jwks"],
        })
        self.assertEqual(result["result"], "WRONG_SCHEMA")
        mode1 = verify_receipt_first_v2({
            "receipt": FIXTURE["evidence"],
            "accepted": FIXTURE["accepted"],
            "authorization": {
                "from": "0x000000000000000000000000000000000000a11c",
                "to": FIXTURE["accepted"]["payTo"],
                "value": FIXTURE["accepted"]["amount"],
                "validAfter": "0",
                "validBefore": "1798300290",
                "nonce": "0x" + "1" * 64,
            },
            "requestedUrl": "https://seller.example/api/paid",
            "jwks": FIXTURE["jwks"],
            "policyObject": {"delivery": {"require": True}},
            "publicSuffixes": ["example", "com"],
            "settledAt": 1798300065,
        })
        self.assertFalse(mode1["bound"])
        self.assertEqual(mode1["result"], FIXTURE["mode1RejectsEvidenceAs"])

    def test_report_and_remote(self):
        message = build_delivery_report_message(FIXTURE["evidence"])
        self.assertEqual(json.loads(message)["schema"], "valid8.delivery-report.v1")
        posted = []

        def fetch(url, *args):
            posted.append(url)
            return 200, json.dumps({"accepted": True})

        result = request_delivery_evidence("https://seller.example/report", {
            "evidence": FIXTURE["evidence"], "fetch": fetch,
        })
        self.assertTrue(result["ok"])
        self.assertEqual(result["status"], 200)
        self.assertEqual(len(posted), 1)
        self.assertFalse(request_delivery_evidence("http://seller.example/report", {
            "evidence": FIXTURE["evidence"], "fetch": fetch,
        })["ok"])

        calls = []

        def remote_fetch(url, *args):
            calls.append(url)
            return 200, json.dumps(FIXTURE["jwks"])

        remote = verify_delivery_evidence_remote({
            "evidence": FIXTURE["evidence"],
            "receipt": FIXTURE["receipt"],
            "accepted": FIXTURE["accepted"],
            "fetch": remote_fetch,
        })
        self.assertEqual(remote["result"], "BOUND")
        self.assertEqual(calls, ["https://issuer.example/.well-known/jwks.json"])

    def test_2000_fuzz_mutations_no_exception(self):
        rng = random.Random(0x5EED1234)
        values = [None, True, False, 0, 1, -1, 1.5, 2 ** 54, "", "x", "0x", [], [1], {}, {"outcome": "pass"}]
        keys = [
            "schema", "issuer", "receiptDigest", "termsHash", "outcome", "deliveredAt", "checkedAt",
            "expiry", "keyId", "alg", "signature", "evidenceDigest", "payer", "payTo", "resource", "extra",
        ]
        for index in range(2000):
            evidence = copy.deepcopy(FIXTURE["evidence"])
            if index % 4 == 0:
                key = rng.choice(keys)
                if rng.random() < 0.3:
                    evidence.pop(key, None)
                else:
                    evidence[key] = rng.choice(values)
            elif index % 4 == 1:
                evidence["signature"] = rng.choice(values)
            elif index % 4 == 2:
                evidence["evidenceDigest"] = rng.choice(values)
            else:
                evidence["schema"] = rng.choice(values)
            verify_input = {
                "evidence": evidence,
                "receipt": copy.deepcopy(FIXTURE["receipt"]),
                "accepted": copy.deepcopy(FIXTURE["accepted"]),
                "jwks": copy.deepcopy(FIXTURE["jwks"]),
            }
            try:
                result = verify_delivery_evidence(verify_input)
                self.assertIn(result["result"], DELIVERY_EVIDENCE_CODES)
                created = create_delivery_evidence(evidence, {"sign": lambda digest, unsigned: _sign(digest)})
                self.assertIn("ok", created)
            except Exception as exc:  # pragma: no cover
                self.fail("delivery evidence raised at %d: %r" % (index, exc))


if __name__ == "__main__":
    unittest.main()
