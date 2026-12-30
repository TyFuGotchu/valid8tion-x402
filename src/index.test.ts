import { describe, expect, it, vi } from "vitest";
import { getAddress, hashTypedData, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  LEGACY_V1_DELIVERY_RECEIPT_DOMAIN,
  LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE,
  LEGACY_V1_DELIVERY_RECEIPT_TYPES,
  RECEIPT_V2_DOMAIN,
  RECEIPT_V2_PRIMARY_TYPE,
  RECEIPT_V2_TYPES,
  VALID8_RECEIPT_HEADER,
  Valid8CircuitBreakerError,
  createReceiptNonce,
  createValid8Fetch,
  encodeReceiptEnvelope,
  hashBody,
  hashDeliveryReceipt,
  isBuyerSignatureValid,
  isDeliveryReceiptValid,
  isSellerSignatureValid,
  legacyV1DeliveryReceiptTypedData,
  parseDeliveryReceipt,
  parseReceiptEnvelope,
  deliveryReceiptTypedData,
  parseSignature,
  serializeDeliveryReceipt,
  verifySellerSignature,
  signValid8Receipt,
  withValid8CircuitBreaker,
  validateReceiptTimeWindow,
  verifyBuyerSignature,
  verifyDeliveryReceiptSignatures,
  verifySellerSignature,
  type LegacyV1DeliveryReceipt,
  type Valid8Warning,
} from "./index";

const BUYER = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");
const SELLER = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
const ASSET = getAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const TX_HASH = `0x${"ab".repeat(32)}` as Hex;
const AGENT_ID = 42;
const TARGET_URL = "https://seller.example/api/paid";
const HEALTH_URL = `https://quicksilveralgo.com/api/v1/agents/${AGENT_ID}/health`;
const RECEIPTS_URL = "https://valid8tion.xyz/api/x402/receipts";
const NOW = BigInt(Math.floor(Date.now() / 1000));

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

async function signedV2(overrides: Record<string, unknown> = {}) {
  return signValid8Receipt({
    sellerAccount: SELLER,
    agentId: AGENT_ID,
    payer: BUYER.address,
    seller: SELLER.address,
    resource: TARGET_URL,
    paymentNetwork: "eip155:8453",
    asset: ASSET,
    amount: 50_000n,
    transactionHash: TX_HASH,
    requestBody: "GET /api/paid",
    responseBody: "hello",
    outcome: "delivered",
    issuedAt: NOW - 10n,
    expiresAt: NOW + 3600n,
    nonce: createReceiptNonce(),
    ...overrides,
  });
}

describe("valid8tion-x402 circuit breaker", () => {
  it("blocks offline, spoofed, and low-score agents before payment", async () => {
    const paidCalls: string[] = [];
    const healthBodies: Record<string, unknown> = {
      [HEALTH_URL]: { agentId: AGENT_ID, score: 15, status: "Healthy" },
      "https://quicksilveralgo.com/api/v1/agents/43/health": {
        agentId: 43,
        score: 95,
        status: "Offline",
      },
      "https://quicksilveralgo.com/api/v1/agents/44/health": {
        agentId: 44,
        score: 90,
        status: "Healthy",
        payToMatch: false,
      },
    };
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url in healthBodies) return jsonResponse(healthBodies[url]);
      paidCalls.push(url);
      return new Response("paid", { status: 200 });
    }) as unknown as typeof fetch;
    const valid8Fetch = createValid8Fetch({
      buyerAccount: BUYER,
      minScore: 60,
      fetchImpl,
    });

    await expect(
      valid8Fetch(TARGET_URL, undefined, { agentId: AGENT_ID })
    ).rejects.toMatchObject({
      name: "Valid8CircuitBreakerError",
      code: "score_below_minimum",
    });
    await expect(
      valid8Fetch(TARGET_URL, undefined, { agentId: 43 })
    ).rejects.toMatchObject({
      name: "Valid8CircuitBreakerError",
      code: "agent_offline",
    });
    await expect(
      valid8Fetch(TARGET_URL, undefined, { agentId: 44 })
    ).rejects.toMatchObject({
      name: "Valid8CircuitBreakerError",
      code: "agent_spoofed",
    });
    expect(paidCalls).toEqual([]);

    try {
      await valid8Fetch(TARGET_URL, undefined, { agentId: AGENT_ID });
      throw new Error("expected circuit breaker error");
    } catch (error) {
      expect(error).toBeInstanceOf(Valid8CircuitBreakerError);
      const structured = error as Valid8CircuitBreakerError;
      expect(structured.agentId).toBe(String(AGENT_ID));
      expect(structured.score).toBe(15);
      expect(structured.minScore).toBe(60);
      expect(structured.toJSON().code).toBe("score_below_minimum");
    }
  });

  it("can warn and continue when failClosed is false", async () => {
    const warnings: Valid8Warning[] = [];
    let paid = false;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === HEALTH_URL) return jsonResponse({ agentId: AGENT_ID, score: 10, status: "Healthy" });
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      if (url === RECEIPTS_URL && init?.method === "POST") {
        return jsonResponse({ ok: true }, 201);
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const valid8Fetch = createValid8Fetch({
      buyerAccount: BUYER,
      agentId: AGENT_ID,
      failClosed: false,
      fetchImpl,
      onWarning: (warning) => warnings.push(warning),
    });
    const response = await valid8Fetch(TARGET_URL);
    expect(response.status).toBe(200);
    expect(paid).toBe(true);
    expect(warnings.some((warning) => warning.code === "score_below_minimum")).toBe(true);
  });
});

describe("valid8tion-x402 v2 typed data", () => {
  it("snapshots RECEIPT_V2_TYPES field-for-field against the published spec text", () => {
    const specText =
      "uint256 agentId, address payer, address seller, string resource, string paymentNetwork, " +
      "address asset, uint256 amount, bytes32 transactionHash, bytes32 requestHash, " +
      "bytes32 responseHash, string outcome, uint64 issuedAt, uint64 expiresAt, bytes32 nonce";
    const expected = specText.split(",").map((part) => {
      const [type, name] = part.trim().split(/\s+/);
      return { name, type };
    });
    expect(RECEIPT_V2_DOMAIN).toEqual({ name: "Valid8tionReceipt", version: "2", chainId: 8453 });
    expect(RECEIPT_V2_DOMAIN).not.toHaveProperty("verifyingContract");
    expect(RECEIPT_V2_PRIMARY_TYPE).toBe("Valid8tionDeliveryReceipt");
    expect(RECEIPT_V2_TYPES.Valid8tionDeliveryReceipt).toEqual(expected);
    expect(RECEIPT_V2_TYPES.Valid8tionDeliveryReceipt).toHaveLength(14);
  });

  it("pins the v2 and legacy v1 domain and type constants", () => {
    expect(RECEIPT_V2_DOMAIN).toEqual({ name: "Valid8tionReceipt", version: "2", chainId: 8453 });
    expect(RECEIPT_V2_PRIMARY_TYPE).toBe("Valid8tionDeliveryReceipt");
    expect(RECEIPT_V2_TYPES.Valid8tionDeliveryReceipt).toHaveLength(14);
    expect(LEGACY_V1_DELIVERY_RECEIPT_DOMAIN).toEqual({
      name: "Valid8tionReceipt",
      version: "1",
      chainId: 8453,
      verifyingContract: "0x4200000000000000000000000000000000000021",
    });
    expect(LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE).toBe("DeliveryReceipt");
    expect(LEGACY_V1_DELIVERY_RECEIPT_TYPES.DeliveryReceipt.map((field) => field.name)).toContain(
      "settledAt"
    );
  });

  it("round-trips an EOA-signed v2 receipt and detects changed fields", async () => {
    const signed = await signedV2();
    const buyerSig = await BUYER.signTypedData(deliveryReceiptTypedData(signed.receipt) as never);
    const receipt = parseDeliveryReceipt(serializeDeliveryReceipt(signed.receipt));
    expect(await verifyBuyerSignature(receipt, buyerSig)).toEqual({ valid: true, reason: null });
    expect(await verifySellerSignature(receipt, signed.sellerSig)).toEqual({ valid: true, reason: null });
    expect(await verifyDeliveryReceiptSignatures(receipt, buyerSig, signed.sellerSig)).toMatchObject({
      buyerValid: true,
      sellerValid: true,
      valid: true,
      reason: null,
    });
    expect(await isBuyerSignatureValid(receipt, buyerSig)).toBe(true);
    expect(await isSellerSignatureValid(receipt, signed.sellerSig)).toBe(true);
    expect(await isDeliveryReceiptValid(receipt, buyerSig, signed.sellerSig)).toBe(true);
    expect(hashDeliveryReceipt(receipt)).toBe(hashTypedData(deliveryReceiptTypedData(signed.receipt) as never));
    expect(await verifySellerSignature(receipt, signed.sellerSig)).toEqual({
      valid: true,
      reason: null,
    });

    const changedAmount = parseDeliveryReceipt({
      ...serializeDeliveryReceipt(signed.receipt),
      amount: (signed.receipt.amount + 1n).toString(),
    });
    expect(await verifyBuyerSignature(changedAmount, buyerSig)).toEqual({
      valid: false,
      reason: "SMART_ACCOUNT_REQUIRES_CLIENT",
    });
    expect(await verifySellerSignature(changedAmount, signed.sellerSig)).toEqual({
      valid: false,
      reason: "SMART_ACCOUNT_REQUIRES_CLIENT",
    });
  });

  it("rejects expired receipts and future issuedAt timestamps", async () => {
    const expired = await signedV2({ issuedAt: NOW - 7200n, expiresAt: NOW - 3600n });
    const buyerSig = await BUYER.signTypedData(deliveryReceiptTypedData(expired.receipt) as never);
    expect(validateReceiptTimeWindow(expired.receipt, NOW)).toEqual({
      valid: false,
      reason: "RECEIPT_EXPIRED",
    });
    expect(await verifyBuyerSignature(expired.receipt, buyerSig)).toEqual({
      valid: false,
      reason: "RECEIPT_EXPIRED",
    });
    expect(
      await verifyDeliveryReceiptSignatures(expired.receipt, buyerSig, expired.sellerSig)
    ).toMatchObject({ valid: false, buyerValid: false, sellerValid: false, reason: "RECEIPT_EXPIRED" });

    const future = await signedV2({ issuedAt: NOW + 3600n, expiresAt: NOW + 7200n });
    const futureSig = await BUYER.signTypedData(deliveryReceiptTypedData(future.receipt) as never);
    expect(validateReceiptTimeWindow(future.receipt, NOW)).toEqual({
      valid: false,
      reason: "RECEIPT_ISSUED_IN_FUTURE",
    });
    expect(await verifyBuyerSignature(future.receipt, futureSig)).toEqual({
      valid: false,
      reason: "RECEIPT_ISSUED_IN_FUTURE",
    });

    const tooLong = await signedV2({
      issuedAt: NOW,
      expiresAt: NOW + 24n * 3600n + 1n,
    });
    expect(validateReceiptTimeWindow(tooLong.receipt, NOW)).toEqual({
      valid: false,
      reason: "RECEIPT_WINDOW_TOO_LONG",
    });
  });

  it("supports smart-account verification through a client and explains the no-client fallback", async () => {
    const contractBuyer = getAddress("0x000000000000000000000000000000000000c0de");
    const signed = await signedV2({ payer: contractBuyer });
    const receipt = signed.receipt;
    const signature = `0x${"11".repeat(65)}` as Hex;
    const verifyTypedData = vi.fn(async () => true);
    const client = { verifyTypedData };

    const result = await verifyBuyerSignature(receipt, signature, { client });
    expect(result).toEqual({ valid: true, reason: null });
    expect(verifyTypedData).toHaveBeenCalledWith(
      expect.objectContaining({
        address: contractBuyer,
        domain: RECEIPT_V2_DOMAIN,
        types: RECEIPT_V2_TYPES,
        primaryType: RECEIPT_V2_PRIMARY_TYPE,
        signature,
        message: expect.objectContaining({
          payer: contractBuyer,
          amount: 50_000n,
          transactionHash: TX_HASH,
        }),
      })
    );

    const fallback = await verifyBuyerSignature(receipt, signature);
    expect(fallback).toEqual({ valid: false, reason: "SMART_ACCOUNT_REQUIRES_CLIENT" });
  });

  it("keeps legacy v1 receipts verifiable with the old domain and envelope", async () => {
    const legacy: LegacyV1DeliveryReceipt = {
      agentId: 42n,
      network: "eip155:8453",
      settlementTx: TX_HASH,
      buyer: getAddress(BUYER.address),
      sellerPayTo: getAddress(SELLER.address),
      asset: ASSET,
      amount: 50_000n,
      requestHash: `0x${"11".repeat(32)}`,
      responseHash: `0x${"22".repeat(32)}`,
      statusCode: 200,
      settledAt: 1_800_000_000n,
    };
    const typed = legacyV1DeliveryReceiptTypedData(legacy);
    const buyerSig = await BUYER.signTypedData(typed as never);
    const sellerSig = await SELLER.signTypedData(typed as never);
    expect(LEGACY_V1_DELIVERY_RECEIPT_DOMAIN).toEqual({
      name: "Valid8tionReceipt",
      version: "1",
      chainId: 8453,
      verifyingContract: "0x4200000000000000000000000000000000000021",
    });
    expect(parseDeliveryReceipt(serializeDeliveryReceipt(legacy))).toEqual(legacy);
    expect(await verifyBuyerSignature(legacy, buyerSig)).toEqual({ valid: true, reason: null });
    expect(await verifySellerSignature(legacy, sellerSig)).toEqual({ valid: true, reason: null });
    expect(await verifyDeliveryReceiptSignatures(legacy, buyerSig, sellerSig)).toMatchObject({
      buyerValid: true,
      sellerValid: true,
      valid: true,
    });

    const envelope = encodeReceiptEnvelope(legacy, sellerSig);
    expect(JSON.parse(envelope)).toMatchObject({ version: 1 });
    expect(JSON.parse(envelope)).not.toHaveProperty("v");
    const parsedLegacy = parseReceiptEnvelope(envelope);
    expect(parsedLegacy?.v).toBe(1);
    expect(parsedLegacy?.receipt).toEqual(legacy);

    const signed = await signedV2();
    const v2Envelope = encodeReceiptEnvelope(signed.receipt, signed.sellerSig);
    expect(JSON.parse(v2Envelope)).toMatchObject({ v: 2, version: "2", sellerSignature: signed.sellerSig });
    const parsedV2 = parseReceiptEnvelope(v2Envelope);
    expect(parsedV2?.v).toBe(2);
    expect(parsedV2?.receipt).toEqual(signed.receipt);
  });

  it("creates random bytes32 nonces", () => {
    const first = createReceiptNonce();
    const second = createReceiptNonce();
    expect(first).toMatch(/^0x[0-9a-f]{64}$/);
    expect(second).toMatch(/^0x[0-9a-f]{64}$/);
    expect(first).not.toBe(second);
  });
});

describe("valid8tion-x402 seller and buyer co-signing", () => {
  it("passes a healthy agent, seller signs the v2 header, and buyer co-signs and submits a valid receipt", async () => {
    const responseBody = JSON.stringify({ ok: true, result: "paid data", amount: 42 });
    const signed = await signedV2({ responseBody });
    expect(signed.headerName).toBe(VALID8_RECEIPT_HEADER);
    expect(signed.responseHash).toBe(hashBody(responseBody));

    const order: string[] = [];
    let submitted: Record<string, unknown> | null = null;
    const verifyUrl = `https://valid8tion.xyz/receipts?q=0x${"12".repeat(32)}`;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === HEALTH_URL) {
        order.push("health");
        return jsonResponse({ agentId: AGENT_ID, score: 88, status: "Healthy" });
      }
      if (url === TARGET_URL) {
        order.push("target");
        return new Response(responseBody, {
          status: 200,
          headers: {
            "content-type": "application/json",
            [VALID8_RECEIPT_HEADER]: signed.headerValue,
          },
        });
      }
      if (url === RECEIPTS_URL && init?.method === "POST") {
        order.push("receipt");
        submitted = JSON.parse(String(init.body)) as Record<string, unknown>;
        return jsonResponse(
          {
            ok: true,
            receiptDigest: `0x${"12".repeat(32)}`,
            witnessSig: `0x${"34".repeat(65)}`,
            easUid: null,
            easUrl: null,
            verifyUrl,
          },
          201
        );
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;

    const valid8Fetch = createValid8Fetch({
      buyerAccount: BUYER,
      agentId: AGENT_ID,
      minScore: 60,
      fetchImpl,
    });
    const response = await valid8Fetch(TARGET_URL);
    expect(await response.text()).toBe(responseBody);
    expect(order).toEqual(["health", "target", "receipt"]);
    expect(submitted).not.toBeNull();
    const payload = submitted as unknown as Record<string, unknown>;
    expect(payload.v).toBe(2);
    const receipt = parseDeliveryReceipt(payload.receipt);
    expect(serializeDeliveryReceipt(receipt)).toMatchObject({
      payer: getAddress(BUYER.address),
      seller: getAddress(SELLER.address),
      resource: TARGET_URL,
      paymentNetwork: "eip155:8453",
      outcome: "delivered",
    });
    expect(payload.version).toBe("2");
    const buyerSig = parseSignature(payload.payerSignature, "payerSignature");
    const sellerSig = parseSignature(payload.sellerSignature, "sellerSignature");
    expect(await verifyBuyerSignature(receipt, buyerSig)).toEqual({ valid: true, reason: null });
    expect(await verifySellerSignature(receipt, sellerSig)).toEqual({ valid: true, reason: null });
    expect(await verifyDeliveryReceiptSignatures(receipt, buyerSig, sellerSig)).toMatchObject({
      buyerValid: true,
      sellerValid: true,
      valid: true,
    });
    expect(response.valid8?.ok).toBe(true);
    expect(response.valid8?.verifyUrl).toBe(verifyUrl);
    expect(response.receiptVerifyUrl).toBe(verifyUrl);
    expect(response.headers.get("X-Valid8-Receipt-Verify-Url")).toBe(verifyUrl);
  });

  it("detects a tampered response body and does not submit a receipt", async () => {
    const signedBody = JSON.stringify({ ok: true, result: "original" });
    const tamperedBody = JSON.stringify({ ok: true, result: "tampered" });
    const signed = await signedV2({ responseBody: signedBody });
    const warnings: Valid8Warning[] = [];
    let receiptPosts = 0;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === HEALTH_URL) return jsonResponse({ agentId: AGENT_ID, score: 88, status: "Healthy" });
      if (url === TARGET_URL) {
        return new Response(tamperedBody, {
          status: 200,
          headers: { "content-type": "application/json", [VALID8_RECEIPT_HEADER]: signed.headerValue },
        });
      }
      if (url === RECEIPTS_URL && init?.method === "POST") {
        receiptPosts += 1;
        return jsonResponse({ ok: true }, 201);
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const valid8Fetch = createValid8Fetch({
      buyerAccount: BUYER,
      agentId: AGENT_ID,
      fetchImpl,
      onWarning: (warning) => warnings.push(warning),
    });
    const response = await valid8Fetch(TARGET_URL);
    expect(await response.text()).toBe(tamperedBody);
    expect(receiptPosts).toBe(0);
    expect(warnings.some((warning) => warning.code === "response_hash_mismatch")).toBe(true);
    expect(response.valid8?.ok).toBe(false);
    expect(response.valid8?.error).toBe("response_hash_mismatch");
  });
});

describe("valid8tion-x402 withValid8CircuitBreaker", () => {
  const BATCH_URL = "https://quicksilveralgo.com/api/x402/precheck/batch";
  const HEALTH_BASE = "https://quicksilveralgo.com";

  it("reads live health and preserves the response body and status for a healthy reference agent", async () => {
    const referenceAgentId = 1238436;
    let targetCalls = 0;
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url === `${HEALTH_BASE}/api/v1/agents/${referenceAgentId}/health`) {
        return jsonResponse({ agentId: referenceAgentId, score: 88, status: "Healthy" });
      }
      if (url === TARGET_URL) {
        targetCalls += 1;
        return new Response("paid-body", { status: 201 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;

    const guardedFetch = withValid8CircuitBreaker(fetchImpl, { batch: true });
    const response = await guardedFetch(TARGET_URL, undefined, { agentId: referenceAgentId });
    expect(response.status).toBe(201);
    expect(await response.text()).toBe("paid-body");
    expect(targetCalls).toBe(1);
  });

  it("stops payment when the health result is blocked or unreachable and failClosed is true", async () => {
    let paid = false;
    const blockedFetch = (async (input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url === `${HEALTH_BASE}/api/v1/agents/42/health`) {
        return jsonResponse({ agentId: 42, score: 95, status: "Offline", decision: "BLOCK" });
      }
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedBlocked = withValid8CircuitBreaker(blockedFetch);
    await expect(
      guardedBlocked(TARGET_URL, undefined, { agentId: 42 })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "agent_offline" });
    expect(paid).toBe(false);

    const unreachableFetch = (async (input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url.startsWith(`${HEALTH_BASE}/api/v1/agents/`)) throw new Error("offline");
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedUnreachable = withValid8CircuitBreaker(unreachableFetch);
    await expect(
      guardedUnreachable(TARGET_URL, undefined, { agentId: 43 })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "health_unavailable" });
    expect(paid).toBe(false);
  });

  it("warns and continues without changing the underlying result when failClosed is false", async () => {
    const warnings: Valid8Warning[] = [];
    let paid = false;
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url === `${HEALTH_BASE}/api/v1/agents/42/health`) {
        return jsonResponse({ agentId: 42, score: 12, status: "Healthy" });
      }
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedFetch = withValid8CircuitBreaker(fetchImpl, {
      failClosed: false,
      onWarning: (warning) => warnings.push(warning),
    });
    const response = await guardedFetch(TARGET_URL, undefined, { agentId: 42 });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("paid");
    expect(paid).toBe(true);
    expect(warnings.some((warning) => warning.code === "score_below_minimum")).toBe(true);
  });

  it("sends batch prechecks with an agentIds body in chunks of 50", async () => {
    const chunks: number[][] = [];
    let paid = false;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === BATCH_URL && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { agentIds: number[] };
        expect(Object.keys(body)).toEqual(["agentIds"]);
        chunks.push(body.agentIds);
        return jsonResponse({
          results: body.agentIds.map((agentId) => ({
            agentId,
            status: "Healthy",
            verdict: "go",
            verdictClass: "allow",
          })),
        });
      }
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedFetch = withValid8CircuitBreaker(fetchImpl, { batch: true });
    const agentIds = Array.from({ length: 120 }, (_, index) => index + 1);
    const response = await guardedFetch(TARGET_URL, undefined, { agentIds });
    expect(response.status).toBe(200);
    expect(paid).toBe(true);
    expect(chunks.map((chunk) => chunk.length)).toEqual([50, 50, 20]);
    expect(chunks.flat()).toEqual(agentIds);
  });

  it("stops a batch payment when any agent is blocked or unknown under failClosed", async () => {
    let paid = false;
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === BATCH_URL && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as { agentIds: number[] };
        return jsonResponse({
          results: body.agentIds.map((agentId) => ({
            agentId,
            status: agentId === 42 ? "Offline" : "Healthy",
            verdict: agentId === 42 ? "avoid" : "go",
            verdictClass: agentId === 42 ? "block" : "allow",
          })),
        });
      }
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedFetch = withValid8CircuitBreaker(fetchImpl, { batch: true });
    await expect(
      guardedFetch(TARGET_URL, undefined, { agentIds: [41, 42] })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "agent_blocked" });
    expect(paid).toBe(false);

    const unreachableFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = urlOf(input);
      if (url === BATCH_URL && init?.method === "POST") throw new Error("offline");
      if (url === TARGET_URL) {
        paid = true;
        return new Response("paid", { status: 200 });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const guardedUnreachable = withValid8CircuitBreaker(unreachableFetch, { batch: true });
    await expect(
      guardedUnreachable(TARGET_URL, undefined, { agentIds: [41] })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "health_unavailable" });
    expect(paid).toBe(false);
  });

  it("rejects a private target and an out-of-range batch id without calling fetch", async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response("nope");
    }) as unknown as typeof fetch;
    const guardedFetch = withValid8CircuitBreaker(fetchImpl, { batch: true, failClosed: false });
    await expect(
      guardedFetch("http://169.254.169.254/latest", undefined, { agentId: 1 })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "health_unavailable" });
    await expect(
      guardedFetch(TARGET_URL, undefined, { agentIds: ["9007199254740993"], failClosed: true })
    ).rejects.toMatchObject({ name: "Valid8CircuitBreakerError", code: "agent_unresolved" });
    expect(calls).toBe(0);
  });
});
