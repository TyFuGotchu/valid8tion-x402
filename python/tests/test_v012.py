import json
import unittest

from valid8tion_x402 import list_clearance_receipts_by_wallet

SELLER = "0x" + "b2" * 20


class FakeResponse:
    def __init__(self, body, status=200):
        self.status = status
        self._raw = json.dumps(body).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def receipt_for(network):
    return {"receiptId": "v8clr_aaaaaaaaaaaa", "payment": {"network": network}}


def opener_for(body, calls=None):
    def opener(request, timeout=None):
        if calls is not None:
            calls.append(request.full_url)
        return FakeResponse(body)
    return opener


class SepoliaLabelsTest(unittest.TestCase):
    def test_labels_present_pass_through(self):
        body = {"ok": True, "items": [
            {"receiptId": "a", "networkLabel": "Base Sepolia", "testnet": True, "receipt": receipt_for("eip155:84532")},
            {"receiptId": "b", "networkLabel": "Base", "testnet": False, "receipt": receipt_for("eip155:8453")},
        ]}
        result = list_clearance_receipts_by_wallet(SELLER, opener=opener_for(body))
        self.assertEqual(result["items"][0]["networkLabel"], "Base Sepolia")
        self.assertTrue(result["items"][0]["testnet"])
        self.assertNotIn("networkLabelMismatch", result["items"][0])
        self.assertEqual(result["items"][1]["networkLabel"], "Base")
        self.assertFalse(result["items"][1]["testnet"])

    def test_labels_missing_are_derived(self):
        body = {"ok": True, "items": [
            {"receiptId": "a", "receipt": receipt_for("eip155:84532")},
            {"receiptId": "b", "receipt": receipt_for("eip155:8453")},
        ]}
        result = list_clearance_receipts_by_wallet(SELLER, opener=opener_for(body))
        self.assertEqual(result["items"][0]["networkLabel"], "Base Sepolia")
        self.assertIs(result["items"][0]["testnet"], True)
        self.assertEqual(result["items"][1]["networkLabel"], "Base")
        self.assertIs(result["items"][1]["testnet"], False)

    def test_mismatched_labels_keep_derived_and_report(self):
        body = {"ok": True, "items": [
            {"receiptId": "a", "networkLabel": "Base", "testnet": False, "receipt": receipt_for("eip155:84532")},
            {"receiptId": "b", "networkLabel": 123, "testnet": 1, "receipt": receipt_for("eip155:84532")},
            {"receiptId": "c", "networkLabel": "Base Sepolia", "testnet": True, "receipt": receipt_for("eip155:8453")},
        ]}
        result = list_clearance_receipts_by_wallet(SELLER, opener=opener_for(body))
        for item in result["items"]:
            self.assertTrue(item["networkLabelMismatch"])
        self.assertEqual(result["items"][0]["networkLabel"], "Base Sepolia")
        self.assertEqual(result["items"][1]["networkLabel"], "Base Sepolia")
        self.assertEqual(result["items"][2]["networkLabel"], "Base")

    def test_network_query_parameter_and_client_filter(self):
        calls = []
        body = {"ok": True, "items": [
            {"receiptId": "a", "receipt": receipt_for("eip155:84532")},
            {"receiptId": "b", "receipt": receipt_for("eip155:8453")},
        ]}
        result = list_clearance_receipts_by_wallet(
            SELLER, network="eip155:84532", opener=opener_for(body, calls)
        )
        self.assertIn("network=eip155%3A84532", calls[0])
        self.assertEqual([item["receiptId"] for item in result["items"]], ["a"])

    def test_malformed_lookup_responses(self):
        for body in (None, [], "text", 12, {"ok": True, "items": None}, {"ok": True, "items": {}}):
            result = list_clearance_receipts_by_wallet(SELLER, opener=opener_for(body))
            self.assertIsInstance(result["ok"], bool)
            self.assertIsInstance(result["items"], list)
        tricky = [
            None, 1, "x" * 100000, [], {"receipt": None}, {"receipt": []}, {"receipt": "x"},
            {"receipt": {"payment": None}}, {"receipt": {"payment": []}},
            {"receipt": {"payment": {"network": "x" * 100000}}},
            {"receipt": {"payment": {"network": "eip155:84532"}}, "networkLabel": "x" * 100000, "testnet": 1},
            {"receipt": receipt_for("eip155:84532"), "__proto__": {"polluted": True}},
        ]
        result = list_clearance_receipts_by_wallet(
            SELLER, opener=opener_for({"ok": True, "items": tricky})
        )
        self.assertTrue(result["ok"])
        for item in result["items"]:
            self.assertIsInstance(item, dict)
            self.assertIn(item.get("networkLabel"), (None, "Base", "Base Sepolia"))
            self.assertIn(item.get("testnet"), (None, True, False))


if __name__ == "__main__":
    unittest.main()
