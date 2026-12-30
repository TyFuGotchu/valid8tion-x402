import inspect
import unittest

from valid8tion_x402 import (
    VALID8_INTEGRATOR_HEADER,
    AsyncValid8Client,
    Valid8Client,
    integrator_headers,
    normalize_integrator,
    with_integrator_header,
    with_valid8_circuit_breaker,
)


class AttributionTests(unittest.TestCase):
    def test_header_name_and_normalization(self):
        self.assertEqual(VALID8_INTEGRATOR_HEADER, "X-Valid8-Integrator")
        self.assertEqual(normalize_integrator("  acme-agent  "), "acme-agent")
        self.assertIsNone(normalize_integrator(""))
        self.assertIsNone(normalize_integrator("bad\nvalue"))
        self.assertIsNone(normalize_integrator("x" * 129))
        self.assertIsNone(normalize_integrator(42))

    def test_headers(self):
        self.assertEqual(integrator_headers("acme"), {"X-Valid8-Integrator": "acme"})
        self.assertEqual(integrator_headers(None), {})
        self.assertEqual(
            with_integrator_header({"accept": "application/json"}, "acme"),
            {"accept": "application/json", "X-Valid8-Integrator": "acme"},
        )

    def test_clients_include_integrator(self):
        sync_client = Valid8Client(integrator="acme")
        async_client = AsyncValid8Client(integrator="acme")
        self.assertEqual(sync_client.headers.get("X-Valid8-Integrator"), "acme")
        self.assertEqual(async_client.headers.get("X-Valid8-Integrator"), "acme")
        sync_client.close()

    def test_circuit_breaker_accepts_integrator(self):
        params = inspect.signature(with_valid8_circuit_breaker).parameters
        self.assertIn("integrator", params)


if __name__ == "__main__":
    unittest.main()
