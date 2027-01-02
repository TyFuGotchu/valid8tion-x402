import base64
import json
import socket
import unittest
import urllib.error
from unittest import mock

from valid8tion_x402 import (
    Valid8Client,
    compute_clearance_receipt_hash,
    issue_clearance_receipt,
    verify_clearance_receipt,
)
from valid8tion_x402.safe_url import SafeUrlError

PAYER = "0x" + "a" * 40
SELLER = "0x" + "b" * 40
ASSET = "0x" + "c" * 40

REQUEST = {
    "network": "eip155:8453",
    "payer": PAYER,
    "payTo": SELLER,
    "asset": ASSET,
    "amount": "10000",
}


class _Response:
    def __init__(self, body):
        self.status = 200
        self._body = json.dumps(body).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def ok_opener(body):
    def opener(request, timeout=0):
        return _Response(body)
    return opener


def fake_infos():
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.18.128.14", 443))]


class V013Tests(unittest.TestCase):
    def test_first_party_hosts_skip_resolved_address_check(self):
        with mock.patch("valid8tion_x402.safe_url.socket.getaddrinfo", return_value=fake_infos()):
            for base_url in ("https://valid8tion.xyz", "https://quicksilveralgo.com"):
                client = Valid8Client(base_url=base_url)
                client._resolve_dns = True
                client._ensure_public_dns()
                self.assertFalse(client._resolve_dns or False)

    def test_custom_host_still_checks_resolved_address(self):
        with mock.patch("valid8tion_x402.safe_url.socket.getaddrinfo", return_value=fake_infos()):
            client = Valid8Client(base_url="https://seller.example")
            client._resolve_dns = True
            with self.assertRaises(SafeUrlError) as raised:
                client._ensure_public_dns()
            self.assertEqual(raised.exception.code, "url_address_not_allowed")

    def test_issue_succeeds_for_first_party_host_behind_proxy_dns(self):
        body = {"ok": True, "receipt": {"receiptId": "v8clr_aaaaaaaaaaaa", "payment": {"network": "eip155:8453"}}}
        with mock.patch("valid8tion_x402.safe_url.socket.getaddrinfo", return_value=fake_infos()):
            result = issue_clearance_receipt(REQUEST, opener=ok_opener(body))
        self.assertTrue(result["ok"])
        self.assertEqual(result["receipt"]["receiptId"], "v8clr_aaaaaaaaaaaa")

    def test_issue_error_mapping(self):
        def timeout_opener(request, timeout=0):
            raise TimeoutError("timed out")

        result = issue_clearance_receipt(REQUEST, opener=timeout_opener)
        self.assertEqual(result["error"], "issuance_timeout")
        self.assertIn("timed out", result["detail"])

        def url_timeout_opener(request, timeout=0):
            raise urllib.error.URLError(TimeoutError("socket timed out"))

        result = issue_clearance_receipt(REQUEST, opener=url_timeout_opener)
        self.assertEqual(result["error"], "issuance_timeout")

        def unreachable_opener(request, timeout=0):
            raise urllib.error.URLError("connection refused")

        result = issue_clearance_receipt(REQUEST, opener=unreachable_opener)
        self.assertEqual(result["error"], "issuance_unreachable")
        self.assertIn("connection refused", result["detail"])

        def safe_url_opener(request, timeout=0):
            raise SafeUrlError("url_address_not_allowed")

        result = issue_clearance_receipt(REQUEST, opener=safe_url_opener)
        self.assertEqual(result["error"], "url_address_not_allowed")
        self.assertEqual(result["detail"], "url_address_not_allowed")

    def test_settlement_fields_are_not_part_of_signed_receipt(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        unsigned = {
            "receiptId": "v8clr_aaaaaaaaaaaa",
            "issuedAt": "2026-12-31T00:00:00.000Z",
            "expiresAt": "2026-12-31T00:01:00.000Z",
            "payment": {
                "network": "eip155:8453",
                "payer": PAYER,
                "payTo": SELLER,
                "asset": ASSET,
                "amount": "10000",
                "resource": "https://seller.example/resource",
                "scheme": "exact",
                "paymentFlow": "authorization",
                "payloadHash": "0x" + "1" * 64,
                "requirementsHash": "0x" + "2" * 64,
                "authorizationNonce": "0x" + "3" * 64,
            },
            "standing": {"outcome": "pass"},
            "intentBinding": {"outcome": "pass"},
            "deliveryEvidence": {"status": "pending_settlement", "reportEndpoint": "/api/x402/delivery"},
            "identity": {},
            "screening": {},
            "policy": {"decision": "allow", "policyVersion": "v1", "maxAmount": "10000", "priceAnomalyScore": 0, "reasons": []},
            "evidence": {},
            "settlement": {},
            "legalDisclaimer": "Not financial advice.",
        }
        private_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("11" * 32))
        from valid8tion_x402.receipt_first import canonicalize_jcs

        digest = compute_clearance_receipt_hash(unsigned)
        signed_body = {**unsigned, "receiptHash": digest}
        signature = base64.urlsafe_b64encode(
            private_key.sign(canonicalize_jcs(signed_body).encode("utf-8"))
        ).decode("ascii").rstrip("=")
        base = {**signed_body, "signature": {"algorithm": "Ed25519", "keyId": "key-1", "value": signature}}
        with_settlement = {
            **base,
            "settlementLink": {
                "status": "settled",
                "txHash": "0x" + "4" * 64,
                "blockNumber": 123,
                "settledAt": "2026-12-31T00:00:30.000Z",
                "method": "eip3009_nonce",
            },
            "settlementNote": "Settled by EIP-3009 nonce.",
        }
        self.assertEqual(compute_clearance_receipt_hash(with_settlement), digest)
        public_raw = private_key.public_key().public_bytes_raw()
        result = verify_clearance_receipt(with_settlement, [public_raw])
        self.assertTrue(result["valid"])
        self.assertIsNone(result["reason"])


if __name__ == "__main__":
    unittest.main()
