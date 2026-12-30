import base64
import json
import sys
import time
import unittest
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from valid8tion_x402 import (  # noqa: E402
    AsyncValid8Client,
    Valid8CircuitBreakerError,
    Valid8Client,
    Valid8Error,
    decode_payment_header,
    with_valid8_circuit_breaker,
)
from valid8tion_x402.safe_url import SafeUrlError  # noqa: E402

PAY_TO = "0xb303c98412fde07780d574bfcbB8Be650745D8c7".lower()
ASSET = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"


def make_payment_requirements():
    return {
        "x402Version": 2,
        "resource": "https://quicksilveralgo.com/api/x402/precheck/42",
        "description": "Valid8 pre-payment health precheck",
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": ASSET,
                "amount": "50000",
                "maxAmountRequired": "50000",
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "resource": "https://quicksilveralgo.com/api/x402/precheck/42",
            }
        ],
        "extensions": {
            "bazaar": {"info": {"input": {"path": "/api/x402/precheck/{id}"}}, "schema": {}},
            "builder-code": {"builderCode": "bc_32m3uifx"},
            "offer-receipt": {"required": False},
        },
    }


def encode_402(payment, as_json=False):
    raw = json.dumps(payment)
    return raw if as_json else base64.b64encode(raw.encode("utf-8")).decode("ascii")


class SyncClientTests(unittest.TestCase):
    def test_precheck_402_quote_parses_accepts_and_extensions(self):
        payment = make_payment_requirements()
        header = encode_402(payment)
        body = {
            **payment,
            "error": "Payment required",
            "price": "$0.05",
            "network": "eip155:8453",
            "vld8Tiers": [{"label": "Holder", "minTokens": "10000"}],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.method, "GET")
            self.assertEqual(request.url.path, "/api/x402/precheck/42")
            return httpx.Response(
                402,
                headers={"PAYMENT-REQUIRED": header, "content-type": "application/json"},
                json=body,
            )

        with Valid8Client(transport=httpx.MockTransport(handler)) as client:
            quote = client.get_agent_precheck_quote(42)

        self.assertTrue(quote["requires_payment"])
        self.assertEqual(quote["agent_id"], 42)
        self.assertEqual(quote["status_code"], 402)
        self.assertEqual(quote["scheme"], "exact")
        self.assertEqual(quote["network"], "eip155:8453")
        self.assertEqual(quote["asset"], ASSET)
        self.assertEqual(quote["amount"], "50000")
        self.assertEqual(quote["pay_to"], PAY_TO)
        self.assertEqual(quote["max_timeout_seconds"], 60)
        self.assertEqual(quote["resource"], "https://quicksilveralgo.com/api/x402/precheck/42")
        self.assertEqual(len(quote["accepts"]), 1)
        self.assertEqual(quote["bazaar"]["info"]["input"]["path"], "/api/x402/precheck/{id}")
        self.assertEqual(quote["builder_code"], {"builderCode": "bc_32m3uifx"})
        self.assertEqual(quote["offer_receipt"], {"required": False})
        self.assertEqual(quote["extensions"]["raw"]["builder-code"]["builderCode"], "bc_32m3uifx")
        self.assertEqual(quote["vld8_tiers"][0]["label"], "Holder")
        self.assertEqual(quote["requirements"]["x402Version"], 2)

    def test_precheck_402_accepts_plain_json_header_and_free_response(self):
        payment = make_payment_requirements()

        def paid_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                402,
                headers={"X-PAYMENT-REQUIRED": encode_402(payment, as_json=True)},
                json={"error": "Payment required"},
            )

        with Valid8Client(transport=httpx.MockTransport(paid_handler)) as client:
            quote = client.get_agent_precheck_quote("42")
        self.assertTrue(quote["requires_payment"])
        self.assertEqual(quote["pay_to"], PAY_TO)

        def free_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"agentId": 42, "verdict": "go", "score": 91, "status": "Healthy"},
            )

        with Valid8Client(transport=httpx.MockTransport(free_handler)) as client:
            free = client.get_agent_precheck_quote(42)
        self.assertFalse(free["requires_payment"])
        self.assertIsNone(free["pay_to"])
        self.assertEqual(free["accepts"], [])
        self.assertEqual(free["body"]["verdict"], "go")

    def test_tier_weekly_and_non_delivery_methods(self):
        seen = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen[request.url.path] = request
            if request.url.path == "/api/v1/vld8/tier":
                return httpx.Response(
                    200,
                    json={
                        "address": "0xb0056ed040fe446e9800ef24ff0eaa13ad6261a2",
                        "balanceFormatted": "50000",
                        "tier": "Pro",
                        "reqPerMin": 600,
                        "freeChecksPerDay": 25,
                        "nextTier": "Business",
                        "tokensNeededForNextTier": "200000",
                        "genesisOperatorEligible": True,
                        "mintClubUrl": "https://mint.club/token/base/VLD8",
                    },
                )
            if request.url.path == "/api/v1/reports/weekly":
                return httpx.Response(
                    200,
                    json={
                        "reportWeek": {"isoWeek": "2026-W52", "generatedAt": "2026-12-24T18:00:00.000Z"},
                        "healthyRatioPct": 62.5,
                        "healthyAgentCount": 123,
                        "x402VerifiedCount": 17,
                        "erc8004FeedbackCount": 4,
                        "nonDeliveryProofCount": 3,
                        "genesisSeatsReserved": 7,
                        "genesisSeatsCap": 50,
                        "topHealthyAgents": [],
                    },
                )
            if request.url.path == "/api/x402/non-delivery":
                return httpx.Response(
                    201,
                    json={"ok": True, "id": "proof_1", "status": "recorded", "verificationUrl": "https://valid8tion.xyz/api/erc8004/feedback/1"},
                )
            return httpx.Response(404, json={"error": "not_found", "message": "Not found"})

        address = "0xB0056eD040Fe446e9800ef24fF0eaa13aD6261a2"
        with Valid8Client(transport=httpx.MockTransport(handler)) as client:
            tier = client.check_vld8_tier(address)
            report = client.get_weekly_report()
            proof = client.submit_non_delivery_proof({"proof": {"nonce": "0x01"}, "payerSignature": "0xabc"})

        self.assertEqual(tier["tier"], "Pro")
        self.assertEqual(seen["/api/v1/vld8/tier"].url.params["address"], address.lower())
        self.assertEqual(report["reportWeek"]["isoWeek"], "2026-W52")
        self.assertEqual(report["genesisSeatsCap"], 50)
        self.assertTrue(proof["ok"])
        self.assertEqual(proof["id"], "proof_1")
        post_request = seen["/api/x402/non-delivery"]
        self.assertEqual(post_request.method, "POST")
        self.assertEqual(json.loads(post_request.content), {"proof": {"nonce": "0x01"}, "payerSignature": "0xabc"})

    def test_non_delivery_error_maps_status_and_code(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(409, json={"error": "NONCE_REUSED", "message": "This nonce was already used."})

        with Valid8Client(transport=httpx.MockTransport(handler)) as client:
            with self.assertRaises(Valid8Error) as raised:
                client.submit_non_delivery_proof({"proof": {}, "payerSignature": "0x0"})
        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.code, "NONCE_REUSED")
        self.assertIn("nonce", str(raised.exception))

    def test_guard_allows_healthy_agent_and_blocks_degraded_offline_low_score_and_mismatch(self):
        health = {
            "agentId": 7,
            "status": "Healthy",
            "score": 88,
            "decision": "NO_KNOWN_ISSUES",
            "agentWallet": "0x00000000000000000000000000000000000000aa",
        }
        state = {"body": health, "health_404": True}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/health") and state["health_404"]:
                return httpx.Response(404, json={"error": "not_found"})
            if request.url.path == "/api/v1/agents/7":
                return httpx.Response(200, json=state["body"])
            return httpx.Response(404, json={"error": "not_found"})

        with Valid8Client(transport=httpx.MockTransport(handler)) as client:
            allowed = client.facilitator_pre_settle_guard(7)
            self.assertTrue(allowed["allow"])
            self.assertEqual(allowed["reason"], "allowed")
            self.assertEqual(set(allowed.keys()), {"allow", "reason", "details"})
            self.assertEqual(allowed["details"]["healthScore"], 88)
            self.assertEqual(allowed["details"]["status"], "Healthy")

            state["body"] = {**health, "status": "Degraded", "score": 64, "decision": "REVIEW"}
            blocked = client.facilitator_pre_settle_guard(7)
            self.assertFalse(blocked["allow"])
            self.assertEqual(blocked["reason"], "status_blocked")

            allowed_degraded = client.facilitator_pre_settle_guard(7, allow_degraded=True)
            self.assertTrue(allowed_degraded["allow"])
            self.assertEqual(allowed_degraded["reason"], "allowed")

            state["body"] = {**health, "status": "Offline", "score": 10, "decision": "BLOCK"}
            offline = client.facilitator_pre_settle_guard(7)
            self.assertFalse(offline["allow"])
            self.assertEqual(offline["reason"], "status_blocked")

            state["body"] = {**health, "status": "Healthy", "score": 42, "decision": "NO_KNOWN_ISSUES"}
            low = client.facilitator_pre_settle_guard(7)
            self.assertFalse(low["allow"])
            self.assertEqual(low["reason"], "health_below_minimum")

            state["body"] = {**health, "status": "Healthy", "score": 90}
            mismatch = client.facilitator_pre_settle_guard(
                7, pay_to="0x00000000000000000000000000000000000000bb"
            )
            self.assertFalse(mismatch["allow"])
            self.assertEqual(mismatch["reason"], "pay_to_mismatch")

            state["body"] = {**health, "status": "Healthy", "score": 90, "payToMismatch": True}
            spoofed = client.facilitator_pre_settle_guard(7)
            self.assertFalse(spoofed["allow"])
            self.assertEqual(spoofed["reason"], "pay_to_mismatch")

    def test_guard_fails_closed_on_transport_error_and_invalid_agent(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("offline", request=request)

        with Valid8Client(transport=httpx.MockTransport(handler)) as client:
            blocked = client.facilitator_pre_settle_guard(7)
            self.assertFalse(blocked["allow"])
            self.assertEqual(blocked["reason"], "health_unavailable")

            invalid = client.facilitator_pre_settle_guard(-1)
            self.assertFalse(invalid["allow"])
            self.assertEqual(invalid["reason"], "agent_unresolved")

    def test_input_validation(self):
        with Valid8Client() as client:
            with self.assertRaises(ValueError):
                client.check_vld8_tier("not-an-address")
            with self.assertRaises(ValueError):
                client.get_agent_precheck_quote(-5)

    def test_decode_payment_header_tolerates_invalid_input(self):
        self.assertIsNone(decode_payment_header(None))
        self.assertIsNone(decode_payment_header("not json"))
        self.assertEqual(decode_payment_header('{"accepts": []}'), {"accepts": []})


class AsyncClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_quote_weekly_and_guard(self):
        payment = make_payment_requirements()
        header = encode_402(payment)
        health = {
            "agentId": 42,
            "status": "Healthy",
            "score": 93,
            "decision": "NO_KNOWN_ISSUES",
            "agentWallet": "0x00000000000000000000000000000000000000aa",
        }

        async def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/x402/precheck/42":
                return httpx.Response(
                    402,
                    headers={"PAYMENT-REQUIRED": header},
                    json={"error": "Payment required"},
                )
            if request.url.path == "/api/v1/reports/weekly":
                return httpx.Response(
                    200,
                    json={"reportWeek": {"isoWeek": "2026-W52"}, "healthyRatioPct": 50, "topHealthyAgents": []},
                )
            if request.url.path == "/api/v1/agents/42/health":
                return httpx.Response(404, json={"error": "not_found"})
            if request.url.path == "/api/v1/agents/42":
                return httpx.Response(200, json=health)
            return httpx.Response(404, json={"error": "not_found"})

        async with AsyncValid8Client(transport=httpx.MockTransport(handler)) as client:
            quote = await client.get_agent_precheck_quote(42)
            report = await client.get_weekly_report()
            decision = await client.facilitator_pre_settle_guard(42)

        self.assertTrue(quote["requires_payment"])
        self.assertEqual(quote["pay_to"], PAY_TO)
        self.assertEqual(quote["builder_code"], {"builderCode": "bc_32m3uifx"})
        self.assertEqual(report["reportWeek"]["isoWeek"], "2026-W52")
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["reason"], "allowed")


class CircuitBreakerWrapperTests(unittest.TestCase):
    def test_wrapper_reads_live_health_for_reference_agent_and_blocks_when_offline(self):
        reference_agent = 1238436
        state = {
            "health": {
                "agentId": reference_agent,
                "score": 88,
                "status": "Healthy",
                "decision": "NO_KNOWN_ISSUES",
            }
        }
        target_calls = []

        def fetch(url, **kwargs):
            path = httpx.URL(url).path
            if path == f"/api/v1/agents/{reference_agent}/health":
                return httpx.Response(200, json=state["health"])
            if path == "/api/paid":
                target_calls.append((url, kwargs))
                return httpx.Response(200, content=b"paid-body")
            return httpx.Response(404, json={"error": "not_found"})

        guarded = with_valid8_circuit_breaker(fetch, batch=True)
        response = guarded("https://seller.example/api/paid", agent_id=reference_agent)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, b"paid-body")
        self.assertEqual(len(target_calls), 1)

        state["health"] = {
            **state["health"],
            "status": "Offline",
            "decision": "BLOCK",
            "score": 10,
        }
        with self.assertRaises(Valid8CircuitBreakerError) as raised:
            guarded("https://seller.example/api/paid", agent_id=reference_agent)
        self.assertEqual(raised.exception.decision, "BLOCK")
        self.assertEqual(len(target_calls), 1)

    def test_wrapper_blocks_unreachable_and_warns_when_not_fail_closed(self):
        reference_agent = 1238436
        state = {
            "health": {
                "agentId": reference_agent,
                "score": 20,
                "status": "Healthy",
                "decision": "NO_KNOWN_ISSUES",
            }
        }
        target_calls = []

        def fetch(url, **kwargs):
            path = httpx.URL(url).path
            if path == f"/api/v1/agents/{reference_agent}/health":
                return httpx.Response(200, json=state["health"])
            if path == "/api/paid":
                target_calls.append(url)
                return httpx.Response(200, content=b"paid")
            return httpx.Response(404, json={"error": "not_found"})

        warnings = []
        guarded = with_valid8_circuit_breaker(
            fetch, batch=True, on_warning=warnings.append
        )
        response = guarded(
            "https://seller.example/api/paid", agent_id=reference_agent, fail_closed=False
        )
        self.assertEqual(response.content, b"paid")
        self.assertEqual(len(target_calls), 1)
        self.assertTrue(any(item["code"] == "agent_blocked" for item in warnings))

        def unreachable(url, **kwargs):
            raise httpx.ConnectError("offline")

        guarded_unreachable = with_valid8_circuit_breaker(unreachable, batch=True)
        with self.assertRaises(Valid8CircuitBreakerError) as raised:
            guarded_unreachable("https://seller.example/api/paid", agent_id=reference_agent)
        self.assertEqual(raised.exception.decision, "UNKNOWN")
        self.assertEqual(raised.exception.code, "health_unavailable")

    def test_wrapper_client_batch_uses_agentIds_body_and_chunks_of_50(self):
        bodies = []
        target_calls = []

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/x402/precheck/batch" and request.method == "POST":
                body = json.loads(request.content)
                bodies.append(body)
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "agentId": agent_id,
                                "status": "Healthy",
                                "verdict": "go",
                                "verdictClass": "allow",
                            }
                            for agent_id in body["agentIds"]
                        ]
                    },
                )
            if request.url.host == "seller.example":
                target_calls.append(str(request.url))
                return httpx.Response(200, content=b"paid")
            return httpx.Response(404, json={"error": "not_found"})

        client = httpx.Client(transport=httpx.MockTransport(handler))
        guarded = with_valid8_circuit_breaker(client, batch=True)
        agent_ids = list(range(1, 52))
        response = guarded("https://seller.example/api/paid", agent_ids=agent_ids)
        self.assertEqual(response.content, b"paid")
        self.assertEqual(len(target_calls), 1)
        self.assertEqual([len(body["agentIds"]) for body in bodies], [50, 1])
        self.assertEqual([list(body.keys()) for body in bodies], [["agentIds"], ["agentIds"]])
        self.assertEqual([item for body in bodies for item in body["agentIds"]], agent_ids)

        def blocked_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/api/x402/precheck/batch":
                return httpx.Response(
                    200,
                    json={
                        "results": [
                            {
                                "agentId": 42,
                                "status": "Offline",
                                "verdict": "avoid",
                                "verdictClass": "block",
                            }
                        ]
                    },
                )
            return httpx.Response(200, content=b"paid")

        blocked_client = httpx.Client(transport=httpx.MockTransport(blocked_handler))
        blocked_guard = with_valid8_circuit_breaker(blocked_client, batch=True)
        with self.assertRaises(Valid8CircuitBreakerError) as raised:
            blocked_guard("https://seller.example/api/paid", agent_ids=[42])
        self.assertEqual(raised.exception.decision, "BLOCK")
        self.assertEqual(raised.exception.code, "agent_blocked")

    def test_clients_keep_pre_settle_guard_and_reject_private_origins(self):
        self.assertTrue(hasattr(Valid8Client, "facilitator_pre_settle_guard"))
        self.assertTrue(hasattr(AsyncValid8Client, "facilitator_pre_settle_guard"))
        for origin in ("http://127.0.0.1", "https://169.254.169.254", "https://localhost"):
            with self.assertRaises(SafeUrlError):
                Valid8Client(base_url=origin)
            with self.assertRaises(SafeUrlError):
                AsyncValid8Client(base_url=origin)

    def test_wrapper_rejects_private_urls_oversized_ids_and_timeouts(self):
        calls = []

        def fetch(url, **kwargs):
            calls.append(url)
            time.sleep(1)
            return httpx.Response(200, content=b"late")

        guarded = with_valid8_circuit_breaker(
            fetch, batch=True, request_timeout=0.2, target_timeout=0.2
        )
        with self.assertRaises(Valid8CircuitBreakerError):
            guarded("http://169.254.169.254/latest", agent_id=1)
        self.assertEqual(calls, [])

        with self.assertRaises(Valid8CircuitBreakerError) as raised:
            guarded("https://seller.example/api/paid", agent_ids=[1, 9007199254740993])
        self.assertEqual(raised.exception.code, "agent_unresolved")
        self.assertEqual(calls, [])

        with self.assertRaises(Valid8CircuitBreakerError) as timed_out:
            guarded("https://seller.example/api/paid", agent_id=1238436)
        self.assertEqual(timed_out.exception.code, "health_unavailable")
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
