import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";

const lookupMock = vi.hoisted(() =>
  vi.fn(async (): Promise<Array<{ address: string }>> => [{ address: "198.18.128.14" }])
);

vi.mock("node:dns/promises", () => ({
  lookup: lookupMock,
}));

import {
  canonicalJson,
  computeClearanceReceiptHash,
  issueClearanceReceipt,
  verifyClearanceReceipt,
  type ClearanceReceipt,
} from "./index.js";

const PAYER = `0x${"a".repeat(40)}`;
const SELLER = `0x${"b".repeat(40)}`;
const ASSET = `0x${"c".repeat(40)}`;

const REQUEST = {
  network: "eip155:8453",
  payer: PAYER,
  payTo: SELLER,
  asset: ASSET,
  amount: "10000",
};

function okFetch() {
  return vi.fn(
    async () =>
      Response.json({
        ok: true,
        receipt: { receiptId: "v8clr_aaaaaaaaaaaa", payment: { network: "eip155:8453" } },
      })
  );
}

describe("0.11.3 issue error mapping and first-party hosts", () => {
  beforeEach(() => {
    lookupMock.mockReset();
    lookupMock.mockResolvedValue([{ address: "198.18.128.14" }]);
  });

  it("succeeds for valid8tion.xyz and quicksilveralgo.com with a proxy fake-IP DNS answer", async () => {
    for (const baseUrl of ["https://valid8tion.xyz", "https://quicksilveralgo.com"]) {
      const fetchImpl = okFetch();
      const result = await issueClearanceReceipt(REQUEST, { baseUrl, fetchImpl: fetchImpl as never });
      expect(result.ok, baseUrl).toBe(true);
      expect(result.receipt?.receiptId).toBe("v8clr_aaaaaaaaaaaa");
      expect(String(fetchImpl.mock.calls[0][0])).toBe(`${baseUrl}/api/x402/clearance/issue`);
    }
  });

  it("still fails a custom baseUrl whose answer is in 198.18.0.0/15", async () => {
    const fetchImpl = okFetch();
    const result = await issueClearanceReceipt(REQUEST, {
      baseUrl: "https://seller.example",
      fetchImpl: fetchImpl as never,
    });
    expect(result.ok).toBe(false);
    expect(result.error).toBe("url_address_not_allowed");
    expect(typeof result.detail).toBe("string");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("still rejects non-https first-party URLs", async () => {
    const fetchImpl = okFetch();
    const result = await issueClearanceReceipt(REQUEST, {
      baseUrl: "http://valid8tion.xyz",
      fetchImpl: fetchImpl as never,
    });
    expect(result.ok).toBe(false);
    expect(result.error).toBe("url_scheme_not_allowed");
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("maps an aborted request to issuance_timeout", async () => {
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      await new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      });
      return new Response("late");
    });
    const result = await issueClearanceReceipt(REQUEST, {
      timeoutMs: 1000,
      fetchImpl: fetchImpl as never,
    });
    expect(result.ok).toBe(false);
    expect(result.error).toBe("issuance_timeout");
    expect(result.detail).toContain("aborted");
  });

  it("maps a real network failure to issuance_unreachable with detail", async () => {
    const fetchImpl = vi.fn(async () => {
      throw new TypeError("fetch failed");
    });
    const result = await issueClearanceReceipt(REQUEST, { fetchImpl: fetchImpl as never });
    expect(result.ok).toBe(false);
    expect(result.error).toBe("issuance_unreachable");
    expect(result.detail).toBe("fetch failed");
  });

  it("keeps redirects rejected", async () => {
    const fetchImpl = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.redirect).toBe("error");
      throw new TypeError("redirect not allowed");
    });
    const result = await issueClearanceReceipt(REQUEST, { fetchImpl: fetchImpl as never });
    expect(result.ok).toBe(false);
    expect(result.error).toBe("issuance_unreachable");
    expect(result.detail).toBe("redirect not allowed");
  });

  it("excludes unsigned settlementLink and settlementNote from the signed receipt", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const unsigned = {
      receiptId: "v8clr_aaaaaaaaaaaa",
      issuedAt: "2026-12-31T00:00:00.000Z",
      expiresAt: "2026-12-31T00:01:00.000Z",
      payment: {
        network: "eip155:8453",
        payer: PAYER,
        payTo: SELLER,
        asset: ASSET,
        amount: "10000",
        resource: "https://seller.example/resource",
        scheme: "exact",
        paymentFlow: "authorization",
        payloadHash: `0x${"1".repeat(64)}`,
        requirementsHash: `0x${"2".repeat(64)}`,
        authorizationNonce: `0x${"3".repeat(64)}`,
      },
      standing: { outcome: "pass" },
      intentBinding: { outcome: "pass" },
      deliveryEvidence: { status: "pending_settlement", reportEndpoint: "/api/x402/delivery" },
      identity: {},
      screening: {},
      policy: { decision: "allow", policyVersion: "v1", maxAmount: "10000", priceAnomalyScore: 0, reasons: [] },
      evidence: {},
      settlement: {},
      legalDisclaimer: "Not financial advice.",
    };
    const hash = computeClearanceReceiptHash(unsigned as unknown as ClearanceReceipt);
    const signedBody = { ...unsigned, receiptHash: hash };
    const value = cryptoSign(null, Buffer.from(canonicalJson(signedBody), "utf8"), privateKey).toString("base64url");
    const base = { ...signedBody, signature: { algorithm: "Ed25519", keyId: "key-1", value } } as unknown as ClearanceReceipt;
    const withSettlement = {
      ...base,
      settlementLink: {
        status: "settled",
        txHash: `0x${"4".repeat(64)}`,
        blockNumber: 123,
        settledAt: "2026-12-31T00:00:30.000Z",
        method: "eip3009_nonce",
      },
      settlementNote: "Settled by EIP-3009 nonce.",
    } as unknown as ClearanceReceipt;
    expect(computeClearanceReceiptHash(withSettlement)).toBe(hash);
    const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    expect(verifyClearanceReceipt(withSettlement, [publicPem])).toMatchObject({
      valid: true,
      reason: null,
    });
  });
});
