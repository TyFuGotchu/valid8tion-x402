import math
import unittest

from valid8tion_x402 import (
    BASE_BLOCK_TIME_SECONDS,
    DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS,
    check_authorization_window_before_signing,
)


class PreSignWindowTests(unittest.TestCase):
    def test_default_is_one_base_block_time(self):
        self.assertEqual(BASE_BLOCK_TIME_SECONDS, 2)
        self.assertEqual(DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS, 2)
        self.assertTrue(check_authorization_window_before_signing({"now": 100, "validBefore": 103}))
        self.assertFalse(check_authorization_window_before_signing({"now": 100, "validBefore": 102}))

    def test_equality_is_not_allowed_one_second_earlier_is_allowed(self):
        self.assertFalse(
            check_authorization_window_before_signing(
                {"now": 1000, "expectedSettlementLatency": 12, "validBefore": 1012}
            )
        )
        self.assertTrue(
            check_authorization_window_before_signing(
                {"now": 1000, "expectedSettlementLatency": 12, "validBefore": 1013}
            )
        )

    def test_latency_below_minimum_is_raised(self):
        for latency in (0, 1):
            self.assertFalse(
                check_authorization_window_before_signing(
                    {"now": 100, "expectedSettlementLatency": latency, "validBefore": 102}
                )
            )
            self.assertTrue(
                check_authorization_window_before_signing(
                    {"now": 100, "expectedSettlementLatency": latency, "validBefore": 103}
                )
            )

    def test_invalid_inputs_return_false(self):
        good = {"now": 1000, "expectedSettlementLatency": 12, "validBefore": 1013}
        for value in (None, [], "x", 1, True):
            self.assertFalse(check_authorization_window_before_signing(value))
        for bad in (
            None,
            "1000",
            1000.5,
            -1,
            float("nan"),
            float("inf"),
            float("-inf"),
            True,
            [],
            {},
        ):
            self.assertFalse(check_authorization_window_before_signing(dict(good, now=bad)))
            self.assertFalse(check_authorization_window_before_signing(dict(good, validBefore=bad)))
            self.assertFalse(
                check_authorization_window_before_signing(dict(good, expectedSettlementLatency=bad))
            )
        missing = dict(good)
        missing.pop("now")
        self.assertFalse(check_authorization_window_before_signing(missing))
        missing = dict(good)
        missing.pop("validBefore")
        self.assertFalse(check_authorization_window_before_signing(missing))


if __name__ == "__main__":
    unittest.main()
