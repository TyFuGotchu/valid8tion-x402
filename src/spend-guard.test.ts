import { createHmac, generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  FACILITATOR_HEADER,
  attachValid8ToFacilitator,
  canonicalJson,
  checkClearanceReceiptBinding,
  createSettlementTelemetryQueue,
  createSpendGuardClient,
  evaluateHostIntent,
  evaluatePayToIntent,
  signFacilitatorHeader,
  verifyClearanceReceipt,
  type ClearanceReceipt,
  type X402FacilitatorHookContext,
  type X402FacilitatorHookFn,
} from "./index";

const PAYER = "0x1111111111111111111111111111111111111111";
const PAYTO = "0x2222222222222222222222222222222222222222";
const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TX = `0x${"a".repeat(64)}`;

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function testSigner() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const raw = spki.subarray(spki.length - 32);
  const publicKeyBase64 = Buffer.from(raw).toString("base64url");
  const keyId = `v8clr_${"test"}`;
  return { privateKey, publicKey, publicKeyBase64, keyId };
}

describe("valid8tion-x402 0.5.0 bounded async telemetry queue", () => {
  it("drops on full without blocking and tracks saturation counts", async () => {
    const dropped: Array<[number, string]> = [];
    const fetchImpl = vi.fn(async () => jsonResponse({ ok: true }, 202)) as unknown as typeof fetch;
    const queue = createSettlementTelemetryQueue({
      baseUrl: "https://quicksilveralgo.com",
      maxSize: 2,
      batchSize: 2,
      flushIntervalMs: 600_000,
      fetchImpl,
      onDrop: (count, reason) => dropped.push([count, reason]),
      now: () => 1_800_000_000_000,
    });
    const event = {
      facilitatorId: "fac-1",
      network: "eip155:8453",
      payer: PAYER,
      payTo: PAYTO,
      asset: ASSET,
      amount: "50000",
      resourceHash: `0x${"b".repeat(64)}`,
      paymentPayloadHash: `0x${"c".repeat(64)}`,
      settlementTx: TX,
      observedAt: 1_800_000_000,
    };

    // Enqueue is synchronous and never awaits network I/O.
    expect(queue.enqueue(event)).toBe(true);
    expect(queue.enqueue(event)).toBe(true);
    expect(queue.enqueue(event)).toBe(false);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(dropped).toEqual([[1, "queue_full"]]);
    expect(queue.stats()).toMatchObject({ queued: 2, enqueued: 2, dropped: 1, sent: 0 });

    const result = await queue.flushOnce();
    expect(result.sent).toBe(2);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(queue.stats()).toMatchObject({ queued: 0, sent: 2, dropped: 1, batches: 1, lastError: null });
    queue.stop();
  });

  it("requeues failed batches within the bound and drops overflow safely", async () => {
    const dropped: number[] = [];
    const fetchImpl = vi.fn(async () => jsonResponse({ error: "down" }, 503)) as unknown as typeof fetch;
    const queue = createSettlementTelemetryQueue({
      maxSize: 2,
      batchSize: 2,
      flushIntervalMs: 600_000,
      fetchImpl,
      onDrop: (count) => dropped.push(count),
    });
    const event = {
      network: "eip155:8453",
      payer: PAYER,
      payTo: PAYTO,
      asset: ASSET,
      amount: "1",
      resourceHash: `0x${"b".repeat(64)}`,
      paymentPayloadHash: `0x${"c".repeat(64)}`,
      settlementTx: TX,
    };
    queue.enqueue(event);
    queue.enqueue(event);
    const result = await queue.flushOnce();
    expect(result).toEqual({ sent: 0, dropped: 0 });
    expect(queue.stats()).toMatchObject({ queued: 2, dropped: 0, sent: 0 });
    expect(queue.stats().lastError).toBe("http_503");
    queue.stop();
  });

  it("signs X-VALID8-FACILITATOR headers with HMAC-SHA256 and attaches them to flushes", async () => {
    const secret = "partner-secret-for-tests";
    const payload = JSON.stringify({ events: [{ eventId: "evt_1" }] });
    const header = signFacilitatorHeader(payload, {
      partnerId: "partner-a",
      secret,
      now: () => 1_800_000_000_000,
      nonce: () => "nonce123",
    });
    const parts = header.split(".");
    expect(parts).toHaveLength(7);
    expect(parts.slice(0, 6)).toEqual([
      "v1",
      "partner-a",
      "1800000000",
      "nonce123",
      "8453",
      expect.stringMatching(/^[0-9a-f]{64}$/),
    ]);
    const expectedSig = createHmac("sha256", secret)
      .update(["v1", "partner-a", "1800000000", "nonce123", "8453", parts[5]].join("|"))
      .digest("base64url");
    expect(parts[6]).toBe(expectedSig);

    const seenHeaders: Record<string, string>[] = [];
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      seenHeaders.push({ ...(init?.headers as Record<string, string>) });
      return jsonResponse({ ok: true }, 202);
    }) as unknown as typeof fetch;
    const queue = createSettlementTelemetryQueue({
      maxSize: 5,
      batchSize: 5,
      flushIntervalMs: 600_000,
      fetchImpl,
      header: { partnerId: "partner-a", secret },
    });
    queue.enqueue({
      network: "eip155:8453",
      payer: PAYER,
      payTo: PAYTO,
      asset: ASSET,
      amount: "50000",
      resourceHash: `0x${"b".repeat(64)}`,
      paymentPayloadHash: `0x${"c".repeat(64)}`,
      settlementTx: TX,
    });
    await queue.flushOnce();
    expect(seenHeaders[0][FACILITATOR_HEADER]).toMatch(/^v1\.partner-a\.\d+\.[A-Za-z0-9_-]+\.8453\.[0-9a-f]{64}\./);
    queue.stop();
  });

  it("registers a non-blocking after-settle hook on x402 facilitators", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ ok: true }, 202)) as unknown as typeof fetch;
    let afterSettle: X402FacilitatorHookFn | undefined;
    const facilitator = {
      onBeforeVerify: vi.fn(),
      onBeforeSettle: vi.fn(),
      onAfterSettle(fn: X402FacilitatorHookFn) {
        afterSettle = fn;
        return this;
      },
    };
    const attached = attachValid8ToFacilitator(facilitator, {
      facilitatorId: "fac-9",
      telemetry: { maxSize: 10, batchSize: 10, flushIntervalMs: 600_000, fetchImpl },
    });
    expect(afterSettle).toBeTypeOf("function");
    expect(attached.valid8TelemetryQueue).toBeDefined();
    const ctx: X402FacilitatorHookContext = {
      requirements: { payTo: PAYTO, network: "eip155:8453", asset: ASSET, amount: "50000", resource: "https://seller.example/api/paid" },
      payload: { authorization: { from: PAYER } },
      settlement: { transaction: TX },
    };
    const start = Date.now();
    const result = afterSettle!(ctx);
    expect(result).toBeInstanceOf(Promise);
    expect(Date.now() - start).toBeLessThan(25);
    expect(fetchImpl).not.toHaveBeenCalled();
    await result;
    expect(attached.valid8TelemetryQueue!.stats()).toMatchObject({ queued: 1, enqueued: 1 });
    await attached.valid8TelemetryQueue!.flushOnce();
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    attached.valid8TelemetryQueue!.stop();
  });
});

describe("valid8tion-x402 0.5.0 Spend Guard and offline verification", () => {
  it("inspects PAYMENT-REQUIRED, requests a clearance receipt, and verifies it offline", async () => {
    const signer = testSigner();
    const nowMs = 1_800_000_000_000;
    expect(signer.keyId).toBeTruthy();
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/x402/clearance/issue")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const unsigned = {
          receiptId: "v8clr_spend_guard_test",
          issuedAt: new Date(nowMs).toISOString(),
          expiresAt: new Date(nowMs + 30_000).toISOString(),
          payment: {
            network: body.network,
            payer: body.payer,
            payTo: body.payTo,
            asset: body.asset,
            amount: body.amount,
            resource: body.resource,
            scheme: body.scheme,
            paymentFlow: body.paymentFlow,
            payloadHash: body.payloadHash,
            requirementsHash: body.requirementsHash,
            authorizationNonce: body.authorizationNonce,
          },
          identity: { origin: "https://seller.example", bindingVerified: true, recipientDrift: false },
          screening: { payer: "not_detected", payTo: "not_detected", contract: "not_detected", ofacDatasetHash: "hash", lastFeedSync: 1_800_000_000 },
          price: { baselineSampleCount: 5 },
          policy: { decision: "allow", policyVersion: "institutional-pre-settlement-v1", maxAmount: "50000", priceAnomalyScore: 1, reasons: [] },
          evidence: { riskSnapshotHash: `0x${"d".repeat(64)}`, engineVersion: "valid8-clearance/1.0.0" },
          settlement: { status: "pre_settlement", transactionHash: null },
          legalDisclaimer: "Valid8 documents automated screening and policy execution and does not certify legal compliance.",
        };
        const signature = cryptoSign(null, Buffer.from(canonicalJson(unsigned), "utf8"), signer.privateKey).toString("base64url");
        const receipt = { ...unsigned, signature: { algorithm: "Ed25519", keyId: signer.keyId, value: signature } } as unknown as ClearanceReceipt;
        return jsonResponse({ ok: true, receipt }, 201);
      }
      if (url.endsWith("/.well-known/valid8-signers.json")) {
        return jsonResponse({ clearanceSigners: [{ keyId: signer.keyId, publicKey: signer.publicKeyBase64 }] });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;

    const guard = createSpendGuardClient({ payer: PAYER, publicKey: signer.publicKeyBase64, fetchImpl, now: () => nowMs });
    const paymentRequired = {
      x402Version: 2,
      resource: "https://seller.example/api/paid",
      accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, amount: "50000", payTo: PAYTO }],
    };
    const result = await guard.inspect(paymentRequired, { paymentFlow: "eip3009" });
    expect(result.allowed).toBe(true);
    expect(result.decision).toBe("allow");
    expect(result.signatureValid).toBe(true);
    expect(result.reasonCodes).toEqual([]);
    expect(result.receipt?.signature.algorithm).toBe("Ed25519");

    const offline = guard.verifyReceipt(result.receipt!, {
      network: "eip155:8453",
      payer: PAYER,
      payTo: PAYTO,
      asset: USDC,
      amount: "50000",
      resource: "https://seller.example/api/paid",
      paymentFlow: "eip3009",
    });
    await expect(offline).resolves.toMatchObject({ valid: true, signatureValid: true });

    // Tampered receipt fails offline Ed25519 verification.
    const tampered = { ...result.receipt!, payment: { ...result.receipt!.payment, amount: "49999" } };
    expect(verifyClearanceReceipt(tampered, [signer.publicKeyBase64]).valid).toBe(false);

    // Local expiry/binding check.
    const expiredBinding = checkClearanceReceiptBinding(result.receipt!, { amount: "50000", now: nowMs + 60_000 });
    expect(expiredBinding.ok).toBe(false);
    expect(expiredBinding.expired).toBe(true);
    expect(expiredBinding.reasons).toContain("receipt_expired");
  });

  it("blocks signing before any clearance request when the price exceeds the local cap", async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ ok: true })) as unknown as typeof fetch;
    const guard = createSpendGuardClient({ payer: PAYER, maxAmountAtomic: "50000", fetchImpl });
    const paymentRequired = {
      x402Version: 2,
      resource: "https://seller.example/api/paid",
      accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, amount: "600000", payTo: PAYTO }],
    };
    const result = await guard.inspect(paymentRequired);
    expect(result.allowed).toBe(false);
    expect(result.reasonCodes).toContain("PRICE_ABOVE_CAP");
    expect(fetchImpl).not.toHaveBeenCalled();

    // parsePaymentRequired accepts a 402 Response PAYMENT-REQUIRED header.
    const { parsePaymentRequiredResponse } = await import("./index");
    const encoded = Buffer.from(JSON.stringify(paymentRequired)).toString("base64");
    const response = new Response(JSON.stringify({ error: "payment_required" }), {
      status: 402,
      headers: { "payment-required": encoded },
    });
    await expect(parsePaymentRequiredResponse(response)).resolves.toMatchObject({ x402Version: 2 });
  });
});

describe("valid8tion-x402 0.5.1 adversarial Spend Guard hardening", () => {
  const nowMs = 1_800_000_000_000;
  const paymentRequired = {
    x402Version: 2,
    resource: "https://seller.example/api/paid",
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, amount: "50000", payTo: PAYTO }],
  };

  function clearanceFetch(signer: ReturnType<typeof testSigner>, counter: { calls: number }) {
    return (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith("/api/x402/clearance/issue")) {
        counter.calls += 1;
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        const unsigned = {
          receiptId: `v8clr_spend_guard_${counter.calls}`,
          issuedAt: new Date(nowMs).toISOString(),
          expiresAt: new Date(nowMs + 30_000).toISOString(),
          payment: {
            network: body.network,
            payer: body.payer,
            payTo: body.payTo,
            asset: body.asset,
            amount: body.amount,
            resource: body.resource,
            scheme: body.scheme,
            paymentFlow: body.paymentFlow,
            payloadHash: body.payloadHash,
            requirementsHash: body.requirementsHash,
            authorizationNonce: body.authorizationNonce,
          },
          identity: { origin: "https://seller.example", bindingVerified: true, recipientDrift: false },
          screening: { payer: "not_detected", payTo: "not_detected", contract: "not_detected", ofacDatasetHash: "hash", lastFeedSync: 1_800_000_000 },
          price: { baselineSampleCount: 5 },
          policy: { decision: "allow", policyVersion: "institutional-pre-settlement-v1", maxAmount: "50000", priceAnomalyScore: 1, reasons: [] },
          evidence: { riskSnapshotHash: `0x${"d".repeat(64)}`, engineVersion: "valid8-clearance/1.0.0" },
          settlement: { status: "pre_settlement", transactionHash: null },
          legalDisclaimer: "Valid8 documents automated screening and policy execution and does not certify legal compliance.",
        };
        const signature = cryptoSign(null, Buffer.from(canonicalJson(unsigned), "utf8"), signer.privateKey).toString("base64url");
        const receipt = { ...unsigned, signature: { algorithm: "Ed25519", keyId: signer.keyId, value: signature } } as unknown as ClearanceReceipt;
        return jsonResponse({ ok: true, receipt }, 201);
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
  }

  it("rejects lookalike, punycode, and mismatched hosts unless explicitly allowlisted", () => {
    expect(evaluateHostIntent({ resourceUrl: "https://seller.example/api", expectedHost: "seller.example" })).toMatchObject({ ok: true });
    expect(
      evaluateHostIntent({ resourceUrl: "https://se11er.example/api", expectedHost: "seller.example" }).reasons
    ).toContain("HOMOGRAPH_HOST_DETECTED");
    expect(
      evaluateHostIntent({ resourceUrl: "https://xn--bcher-kva.example/api", expectedHost: "bucher.example" }).reasons
    ).toContain("HOMOGRAPH_HOST_DETECTED");
    expect(
      evaluateHostIntent({ resourceUrl: "https://evil.example/api", expectedHost: "seller.example" }).reasons
    ).toContain("INTENT_HOST_MISMATCH");
    expect(
      evaluateHostIntent({ resourceUrl: "https://evil.example/api", allowedHosts: ["seller.example"] }).reasons
    ).toContain("INTENT_HOST_MISMATCH");
    expect(
      evaluateHostIntent({ resourceUrl: "https://xn--bcher-kva.example/api", allowedHosts: ["xn--bcher-kva.example"] })
    ).toMatchObject({ ok: true });
  });

  it("enforces expected and allowed payTo addresses", () => {
    expect(evaluatePayToIntent({ payTo: PAYTO, expectedPayTo: PAYTO.toUpperCase().replace("0X", "0x") })).toEqual([]);
    expect(evaluatePayToIntent({ payTo: PAYTO, expectedPayTo: "0x3333333333333333333333333333333333333333" })).toContain(
      "INTENT_PAYTO_MISMATCH"
    );
    expect(evaluatePayToIntent({ payTo: PAYTO, allowedPayTo: ["0x3333333333333333333333333333333333333333"] })).toContain(
      "INTENT_PAYTO_MISMATCH"
    );
    expect(evaluatePayToIntent({ payTo: "not-an-address" })).toContain("INTENT_PAYTO_MISMATCH");
  });

  it("blocks a duplicate settlement retry for the same intent unless retry is explicit or intentKey is fresh", async () => {
    const signer = testSigner();
    const counter = { calls: 0 };
    const guard = createSpendGuardClient({
      payer: PAYER,
      publicKey: signer.publicKeyBase64,
      fetchImpl: clearanceFetch(signer, counter),
      now: () => nowMs,
      expectedHost: "seller.example",
      expectedPayTo: PAYTO,
    });

    const first = await guard.inspect(paymentRequired);
    expect(first.allowed).toBe(true);
    expect(counter.calls).toBe(1);

    const retry = await guard.inspect(paymentRequired);
    expect(retry.allowed).toBe(false);
    expect(retry.reasonCodes).toContain("DUPLICATE_SETTLEMENT_RETRY_BLOCKED");
    expect(counter.calls).toBe(1);

    const explicitRetry = await guard.inspect(paymentRequired, { allowDuplicateRetry: true });
    expect(explicitRetry.allowed).toBe(true);
    expect(counter.calls).toBe(2);

    const freshIntent = await guard.inspect(paymentRequired, { intentKey: "order-2" });
    expect(freshIntent.allowed).toBe(true);
    expect(counter.calls).toBe(3);

    const blockedHost = await guard.inspect({ ...paymentRequired, resource: "https://se11er.example/api/paid" });
    expect(blockedHost.allowed).toBe(false);
    expect(blockedHost.reasonCodes).toContain("HOMOGRAPH_HOST_DETECTED");

    const blockedPayTo = await guard.inspect({
      ...paymentRequired,
      accepts: [{ ...paymentRequired.accepts[0], payTo: "0x3333333333333333333333333333333333333333" }],
    });
    expect(blockedPayTo.allowed).toBe(false);
    expect(blockedPayTo.reasonCodes).toContain("INTENT_PAYTO_MISMATCH");
  });
});
