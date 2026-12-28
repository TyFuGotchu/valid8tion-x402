import { describe, expect, it } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  AUTHORIZE_INTENT_BASE_USDC,
  AuthorizePaymentIntentError,
  authorizePaymentIntent,
  canonicalJson,
  checkClearanceReceiptBinding,
  computeClearanceReceiptHash,
  createSpendGuardClient,
  verifyClearanceReceipt,
  type ClearanceReceipt,
} from "./index.js";

function makeSigner() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  function signReceipt(unsigned: Omit<ClearanceReceipt, "signature">): ClearanceReceipt {
    const signature = sign(null, Buffer.from(canonicalJson(unsigned), "utf8"), privateKey).toString("base64url");
    return { ...unsigned, signature: { algorithm: "Ed25519", keyId: "test-key", value: signature } };
  }
  return { publicPem, signReceipt };
}

function buildReceipt(signer: ReturnType<typeof makeSigner>, overrides: Partial<ClearanceReceipt> = {}): ClearanceReceipt {
  const base = {
    receiptId: "rcpt_test",
    issuedAt: new Date(1_800_000_000_000).toISOString(),
    expiresAt: new Date(1_800_000_030_000).toISOString(),
    expectedHost: "api.seller.example",
    payment: {
      network: "eip155:8453",
      payer: "0x1111111111111111111111111111111111111111",
      payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
      asset: AUTHORIZE_INTENT_BASE_USDC,
      amount: "5000",
      resource: "https://api.seller.example/paid",
      scheme: "exact",
      paymentFlow: "eip3009",
      payloadHash: `0x${"1".repeat(64)}`,
      requirementsHash: `0x${"2".repeat(64)}`,
      authorizationNonce: "ai_test",
      paymentNonce: `0x${"a".repeat(64)}`,
      authorizationHash: `0x${"b".repeat(64)}`,
    },
    standing: {
      status: "allow" as const,
      ofacStatus: "not_detected" as const,
      ofacDatasetHash: "sha256:test",
    },
    intentBinding: {
      status: "matched" as const,
      expectedHost: "api.seller.example",
      actualHost: "api.seller.example",
      homographCheck: { detected: false },
    },
    deliveryEvidence: {
      status: "pending_settlement" as const,
      reportEndpoint: "/api/x402/delivery/report",
    },
    identity: {},
    screening: { payer: "not_detected", payTo: "not_detected", contract: "not_detected" },
    policy: {
      decision: "allow" as const,
      policyVersion: "test",
      maxAmount: "5000",
      priceAnomalyScore: 0,
      reasons: [],
    },
    evidence: {},
    settlement: { status: "pre_settlement" },
    legalDisclaimer: "Automated screening only.",
    ...overrides,
  };
  const hash = computeClearanceReceiptHash(base as unknown as ClearanceReceipt);
  const unsigned = { ...base, receiptHash: hash };
  return signer.signReceipt(unsigned);
}

const INTENT_INPUT = {
  expectedHost: "api.seller.example",
  resource: "https://api.seller.example/paid",
  payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
  maxAmount: "5000",
  paymentNonce: `0x${"a".repeat(64)}`,
};

describe("valid8tion-x402 0.5.2 receiptHash and paymentNonce binding", () => {
  it("computes and verifies the deterministic SHA-256 receiptHash", () => {
    const signer = makeSigner();
    const receipt = buildReceipt(signer);
    expect(receipt.receiptHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(computeClearanceReceiptHash(receipt)).toBe(receipt.receiptHash);
    expect(verifyClearanceReceipt(receipt, [signer.publicPem])).toMatchObject({ valid: true, reason: null });
    expect(verifyClearanceReceipt({ ...receipt, receiptHash: `0x${"0".repeat(64)}` }, [signer.publicPem])).toMatchObject({
      valid: false,
      reason: "receipt_hash_mismatch",
    });
  });

  it("checks paymentNonce, authorizationHash, expectedHost, and receiptHash binding", () => {
    const signer = makeSigner();
    const receipt = buildReceipt(signer);
    const ok = checkClearanceReceiptBinding(receipt, {
      paymentNonce: `0x${"a".repeat(64)}`,
      authorizationHash: `0x${"b".repeat(64)}`,
      expectedHost: "API.SELLER.EXAMPLE",
      receiptHash: receipt.receiptHash,
      now: 1_800_000_010_000,
    });
    expect(ok).toEqual({ ok: true, expired: false, reasons: [] });
    const bad = checkClearanceReceiptBinding(receipt, {
      paymentNonce: `0x${"c".repeat(64)}`,
      authorizationHash: `0x${"d".repeat(64)}`,
      expectedHost: "other.example",
      receiptHash: `0x${"e".repeat(64)}`,
      now: 1_800_000_010_000,
    });
    expect(bad.ok).toBe(false);
    expect(bad.reasons).toEqual(
      expect.arrayContaining([
        "payment_paymentNonce_mismatch",
        "payment_authorizationHash_mismatch",
        "receipt_hash_mismatch",
        "intent_binding_host_mismatch",
      ])
    );
  });

  it("authorizePaymentIntent returns verified receipt, receiptHash, and layer objects", async () => {
    const signer = makeSigner();
    const receipt = buildReceipt(signer);
    let captured: { url: string; headers: Record<string, string>; body: Record<string, unknown> } | null = null;
    const fetchImpl: typeof fetch = async (url, init) => {
      captured = {
        url: String(url),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: JSON.parse(String(init?.body)),
      };
      return new Response(JSON.stringify({ receipt }), {
        status: 201,
        headers: { "content-type": "application/json" },
      });
    };
    const result = await authorizePaymentIntent(INTENT_INPUT, {
      apiKey: "v8_live_test",
      publicKey: signer.publicPem,
      fetchImpl,
    });
    expect(captured!.url).toBe("https://quicksilveralgo.com/api/x402/authorize-intent");
    expect(captured!.headers["x-valid8-key"]).toBe("v8_live_test");
    expect(captured!.body).toMatchObject({
      expectedHost: "api.seller.example",
      payTo: INTENT_INPUT.payTo,
      asset: AUTHORIZE_INTENT_BASE_USDC,
      maxAmount: "5000",
      paymentNonce: INTENT_INPUT.paymentNonce,
      chainId: 8453,
    });
    expect(result).toMatchObject({
      signatureValid: true,
      status: 201,
      receiptHash: receipt.receiptHash,
      standing: receipt.standing,
      intentBinding: receipt.intentBinding,
      deliveryEvidence: receipt.deliveryEvidence,
    });
  });

  it("surfaces the x402 v2 challenge on 402 and rejects invalid signatures", async () => {
    const paymentRequired = {
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          asset: AUTHORIZE_INTENT_BASE_USDC,
          amount: "5000",
          payTo: INTENT_INPUT.payTo,
        },
      ],
    };
    const challengeFetch: typeof fetch = async () =>
      new Response(JSON.stringify(paymentRequired), {
        status: 402,
        headers: { "content-type": "application/json", "payment-required": Buffer.from(JSON.stringify(paymentRequired)).toString("base64") },
      });
    await expect(authorizePaymentIntent(INTENT_INPUT, { fetchImpl: challengeFetch })).rejects.toMatchObject({
      name: "AuthorizePaymentIntentError",
      code: "payment_required",
      status: 402,
      paymentRequired,
    });

    const signer = makeSigner();
    const receipt = buildReceipt(signer);
    const tampered = { ...receipt, legalDisclaimer: "changed" };
    const tamperedFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ receipt: tampered }), { status: 200, headers: { "content-type": "application/json" } });
    await expect(
      authorizePaymentIntent(INTENT_INPUT, { publicKey: signer.publicPem, fetchImpl: tamperedFetch })
    ).rejects.toBeInstanceOf(AuthorizePaymentIntentError);
  });

  it("returns bindingMode for omitted and supplied paymentNonce", async () => {
    const signer = makeSigner();
    const supplied = `0x${"a".repeat(64)}`;

    const baseReceipt = buildReceipt(signer);
    const { paymentNonce: _omitted, ...paymentWithoutNonce } = baseReceipt.payment;
    const omittedUnsigned = { ...baseReceipt, payment: paymentWithoutNonce };
    delete (omittedUnsigned as { signature?: unknown }).signature;
    delete (omittedUnsigned as { receiptHash?: unknown }).receiptHash;
    const omittedHash = computeClearanceReceiptHash(omittedUnsigned as unknown as ClearanceReceipt);
    const omittedReceipt = signer.signReceipt({ ...omittedUnsigned, receiptHash: omittedHash } as Omit<ClearanceReceipt, "signature">);

    const responseFor = (receipt: ClearanceReceipt): typeof fetch => async () =>
      new Response(JSON.stringify({ receipt }), { status: 201, headers: { "content-type": "application/json" } });

    const receiptFirst = await authorizePaymentIntent(INTENT_INPUT, {
      publicKey: signer.publicPem,
      fetchImpl: responseFor(omittedReceipt),
    });
    expect(receiptFirst.bindingMode).toBe("receipt_first_eip3009_nonce");
    expect(receiptFirst.recommendedEip3009Nonce).toBe(omittedReceipt.receiptHash);
    expect(receiptFirst.recommendedEip3009Nonce).toMatch(/^0x[0-9a-f]{64}$/);
    expect(receiptFirst.receipt.payment).not.toHaveProperty("paymentNonce");

    const suppliedReceipt = buildReceipt(signer, {
      payment: { ...baseReceipt.payment, paymentNonce: supplied },
    });
    const nonceFirst = await authorizePaymentIntent(
      { ...INTENT_INPUT, paymentNonce: supplied },
      { publicKey: signer.publicPem, fetchImpl: responseFor(suppliedReceipt) }
    );
    expect(nonceFirst.bindingMode).toBe("nonce_first_fallback");
    expect(nonceFirst.recommendedEip3009Nonce).toBeNull();
    expect(nonceFirst.receipt.payment.paymentNonce).toBe(supplied);
  });

  it("Spend Guard sends paymentNonce/expectedHost and surfaces receiptHash and layers", async () => {
    const signer = makeSigner();
    const receipt = buildReceipt(signer, {
      payment: {
        ...buildReceipt(signer).payment,
        network: "eip155:8453",
        asset: AUTHORIZE_INTENT_BASE_USDC,
        amount: "5000",
        resource: "https://api.seller.example/paid",
        payTo: INTENT_INPUT.payTo,
      },
    });
    let requestBody: Record<string, unknown> = {};
    const fetchImpl: typeof fetch = async (_url, init) => {
      requestBody = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ receipt }), { status: 201, headers: { "content-type": "application/json" } });
    };
    const guard = createSpendGuardClient({
      payer: "0x1111111111111111111111111111111111111111",
      publicKey: signer.publicPem,
      expectedHost: "api.seller.example",
      paymentNonce: `0x${"a".repeat(64)}`,
      authorizationHash: `0x${"b".repeat(64)}`,
      expectedReceiptHash: receipt.receiptHash,
      fetchImpl,
      now: () => 1_800_000_010_000,
    });
    const result = await guard.inspect(
      {
        x402Version: 2,
        resource: { url: "https://api.seller.example/paid" },
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: AUTHORIZE_INTENT_BASE_USDC,
            amount: "5000",
            payTo: INTENT_INPUT.payTo,
            resource: "https://api.seller.example/paid",
          },
        ],
      },
      { payloadHash: `0x${"1".repeat(64)}`, requirementsHash: `0x${"2".repeat(64)}`, authorizationNonce: "ai_test" }
    );
    expect(requestBody).toMatchObject({
      paymentNonce: `0x${"a".repeat(64)}`,
      authorizationHash: `0x${"b".repeat(64)}`,
      expectedHost: "api.seller.example",
    });
    expect(result.allowed).toBe(true);
    expect(result.receiptHash).toBe(receipt.receiptHash);
    expect(result.standing).toMatchObject({ ofacStatus: "not_detected" });
    expect(result.intentBinding).toMatchObject({ status: "matched" });
    expect(result.deliveryEvidence).toMatchObject({ status: "pending_settlement" });
  });
});
