import unittest

from valid8tion_x402 import (
    HIRE_BUILDER_CODE_DATA_SUFFIX,
    append_builder_code,
    build_receipt_anchor_proof,
    check_buyer_authorization_valid_before,
    check_clearing_compatibility,
    check_payto_dns,
    clearance_receipt_field_reasons,
    compute_receipt_anchor_leaf,
    compute_receipt_anchor_root,
    count_builder_code_suffix,
    evaluate_call_plan,
    filter_prediction_permits,
    filter_tokenized_stocks_records,
    filter_vault_deposit_flows,
    has_launchpad_b20_fields,
    has_tokenized_stock_fields,
    holder_eligibility_allows,
    is_allowed_clearance_ttl,
    is_valid_dns_domain,
    list_clearance_receipts_by_wallet,
    parse_x402_payto_txt_record,
    register_agent_builder_code,
    verify_receipt_anchor_proof,
)

SELLER = "0x" + "b2" * 20
THIEF = "0x" + "d4" * 20
ISSUANCE_ID = "v8iss_" + "a" * 32
DIGEST = "0x" + "c" * 64


class BuyerValidBeforeTest(unittest.TestCase):
    def test_equal_below_above_malformed(self):
        self.assertEqual(check_buyer_authorization_valid_before({"validBefore": 100, "expiry": 100})["decision"], "allow")
        self.assertEqual(check_buyer_authorization_valid_before({"validBefore": 99, "expiry": 100})["allow"], True)
        above = check_buyer_authorization_valid_before({"validBefore": 101, "expiry": 100})
        self.assertEqual(above["reasons"], ["AUTHORIZATION_OUTLIVES_RECEIPT"])
        for bad in (None, {}, {"validBefore": 1.5, "expiry": 2}, {"validBefore": "01", "expiry": "2"}, {"validBefore": True, "expiry": 2}):
            self.assertEqual(check_buyer_authorization_valid_before(bad)["reasons"], ["MISSING_FIELD"])


class PayToDnsTest(unittest.TestCase):
    def test_parser_cases(self):
        self.assertTrue(parse_x402_payto_txt_record(f"v=x402payto1; a={SELLER}")["ok"])
        self.assertEqual(parse_x402_payto_txt_record(f"v=x402payto1; payto={SELLER}")["source"], "payto")
        self.assertEqual(parse_x402_payto_txt_record(f"v=x402payto1; a={SELLER}; payto={SELLER.lower()}")["source"], "both")
        self.assertEqual(parse_x402_payto_txt_record(f"v=x402payto1; a={SELLER}; payto={THIEF}")["reason"], "a_payto_mismatch")
        self.assertEqual(parse_x402_payto_txt_record(f"v=x402payto1; a={SELLER}; a={SELLER}")["reason"], "repeated_key_a")
        self.assertEqual(parse_x402_payto_txt_record(f"v=x402payto1; payto={SELLER}; payto={SELLER}")["reason"], "repeated_key_payto")
        self.assertEqual(parse_x402_payto_txt_record("v=x402payto1; payto=nonsense")["reason"], "bad_payto_address")
        self.assertEqual(parse_x402_payto_txt_record("payto=x")["reason"], "unsupported_version")
        self.assertEqual(parse_x402_payto_txt_record("v=x402payto1; badpair")["reason"], "bad_pair")

    def test_dns_validation(self):
        self.assertTrue(is_valid_dns_domain("seller.example"))
        self.assertFalse(is_valid_dns_domain("../evil.example"))
        result = check_payto_dns("bad domain", SELLER)
        self.assertEqual(result["reason"], "bad_domain")


class PlanGuardTest(unittest.TestCase):
    def test_suffix_once_and_approvals(self):
        body = "0" * 24 + SELLER[2:] + "f" * 64
        call = {"to": SELLER, "data": "0x095ea7b3" + body}
        missing = evaluate_call_plan({"calls": [call]})
        codes = [f["code"] for f in missing["findings"]]
        self.assertIn("DATA_SUFFIX_MISSING", codes)
        self.assertIn("APPROVAL_UNLIMITED", codes)
        once = evaluate_call_plan({"calls": [{"to": SELLER, "data": append_builder_code(call["data"])}]})
        self.assertTrue(once["builderCodeSuffix"]["valid"])
        twice = evaluate_call_plan({"calls": [{"to": SELLER, "data": append_builder_code(call["data"]) + HIRE_BUILDER_CODE_DATA_SUFFIX[2:]}]})
        self.assertIn("DATA_SUFFIX_DUPLICATED", [f["code"] for f in twice["findings"]])
        nested = evaluate_call_plan({"calls": [{"to": SELLER, "data": call["data"], "calls": [call]}]})
        self.assertIn("PLAN_NESTING_TOO_DEEP", [f["code"] for f in nested["findings"]])


class ClearanceTest(unittest.TestCase):
    def test_fields_and_anchor(self):
        reasons = clearance_receipt_field_reasons({"payment": {"network": "eip155:84532"}, "issuanceId": "bad"})
        self.assertEqual(reasons, ["issuance_id_malformed"])
        self.assertIn("network_not_supported", clearance_receipt_field_reasons({"payment": {"network": "eip155:1"}}))
        self.assertEqual(
            clearance_receipt_field_reasons({"payment": {"network": "eip155:8453"}, "issuedAtMs": 1.5}),
            ["issued_at_ms_malformed"],
        )
        self.assertIn(
            "issued_at_ms_malformed",
            clearance_receipt_field_reasons({"payment": {"network": "eip155:8453"}, "issuedAtMs": "1"}),
        )
        self.assertTrue(is_allowed_clearance_ttl(604800))
        self.assertFalse(is_allowed_clearance_ttl(31))
        leaf = compute_receipt_anchor_leaf({"receiptDigest": DIGEST[2:], "issuanceId": ISSUANCE_ID, "issuedAtMs": 1})
        other = compute_receipt_anchor_leaf({"receiptDigest": "d" * 64, "issuanceId": ISSUANCE_ID, "issuedAtMs": 2})
        root = compute_receipt_anchor_root([leaf, other])["root"]
        proof = build_receipt_anchor_proof([leaf, other], leaf)
        self.assertTrue(verify_receipt_anchor_proof(proof, {"leaf": leaf, "root": root}))
        self.assertFalse(verify_receipt_anchor_proof({**proof, "root": "0xzz"}))

    def test_by_wallet_validation_and_clearing(self):
        self.assertEqual(list_clearance_receipts_by_wallet("bad")["error"], "address_malformed")
        self.assertEqual(list_clearance_receipts_by_wallet(SELLER, limit=101)["error"], "limit_malformed")
        self.assertEqual(list_clearance_receipts_by_wallet(SELLER, cursor="bad cursor")["error"], "cursor_malformed")
        self.assertEqual(list_clearance_receipts_by_wallet(SELLER, network="eip155:1")["error"], "network_not_supported")
        compat = check_clearing_compatibility({"payment": {"network": "eip155:84532", "scheme": "clearing"}}, has_selectable_nonce=False)
        self.assertTrue(compat["ok"])
        self.assertTrue(compat["supported"])
        self.assertFalse(check_clearing_compatibility({"payment": {"network": "eip155:1"}})["ok"])


class HelpersTest(unittest.TestCase):
    def test_builder_code_and_filters(self):
        raw = append_builder_code("0x1234")
        self.assertEqual(count_builder_code_suffix(raw), 1)
        self.assertEqual(count_builder_code_suffix(append_builder_code(raw)), 1)
        self.assertEqual(register_agent_builder_code("0x123")["code"], "invalid_address")
        self.assertTrue(has_tokenized_stock_fields({"oraclePaused": True}))
        self.assertTrue(has_launchpad_b20_fields({"supplyCap": "1"}))
        self.assertFalse(holder_eligibility_allows({"holderEligibility": {"receiver": {"eligible": False}}}))
        self.assertEqual(len(filter_tokenized_stocks_records([{"track": "stocks"}, {"track": "crypto"}])), 1)
        self.assertEqual(len(filter_vault_deposit_flows([{"kind": "deposit"}, {"kind": "fill"}])), 1)
        self.assertEqual(len(filter_prediction_permits([{"category": "predictions"}, {}])), 1)
        self.assertEqual(HIRE_BUILDER_CODE_DATA_SUFFIX, "0x62635f33326d33756966780b0080218021802180218021802180218021")


if __name__ == "__main__":
    unittest.main()
