import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  RECEIPT_FIRST_V2_RESULT_CODES,
  canonicalizeJcs,
  computePolicyVersion,
  publicSuffixOwner,
  rfc7638Thumbprint,
  verifyReceiptFirstV2,
  type ReceiptFirstV2VerificationInput,
} from "./index.js";

interface VectorCase extends ReceiptFirstV2VerificationInput {
  name: string;
  expect: string;
  why: string;
}

function loadCases(file: string): VectorCase[] {
  const raw = readFileSync(new URL(`../test-fixtures/receipt-first/${file}`, import.meta.url), "utf8");
  return (JSON.parse(raw) as { cases: VectorCase[] }).cases;
}

describe("x402 receipt-first v2 conformance (suite 71082ef, 76/76 Mode 1)", () => {
  const vectors = loadCases("vectors.json");
  const buyerList = loadCases("buyer_list.json");

  it("vectors.json: 64 / 64 PASS", () => {
    let passed = 0;
    const failures: string[] = [];
    for (const testCase of vectors) {
      const result = verifyReceiptFirstV2(testCase);
      if (result.result === testCase.expect) {
        passed += 1;
      } else {
        failures.push(`${testCase.name}: expected ${testCase.expect}, got ${result.result}`);
      }
      if (testCase.expect === "BOUND") {
        expect(result.issuer).toBe(testCase.receipt.issuer);
      }
    }
    console.log(`vectors.json: ${passed} / ${vectors.length} PASS`);
    expect(failures).toEqual([]);
    expect(passed).toBe(64);
    expect(vectors).toHaveLength(64);
  });

  it("buyer_list.json: 12 / 12 PASS", () => {
    let passed = 0;
    const failures: string[] = [];
    for (const testCase of buyerList) {
      const result = verifyReceiptFirstV2(testCase);
      if (result.result === testCase.expect) {
        passed += 1;
      } else {
        failures.push(`${testCase.name}: expected ${testCase.expect}, got ${result.result}`);
      }
      expect(result.issuer).toBe(testCase.receipt.issuer);
    }
    console.log(`buyer_list.json: ${passed} / ${buyerList.length} PASS`);
    console.log(`Total: ${vectors.length + buyerList.length} / ${vectors.length + buyerList.length} PASS`);
    expect(failures).toEqual([]);
    expect(passed).toBe(12);
    expect(buyerList).toHaveLength(12);
  });

  it("returns AUTHORIZATION_OUTLIVES_RECEIPT for missing, null, or empty authorization.validBefore", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const clone = () =>
      structuredClone(base!) as unknown as {
        authorization: Record<string, unknown>;
        [key: string]: unknown;
      };

    const intact = clone();
    expect(verifyReceiptFirstV2(intact as unknown as ReceiptFirstV2VerificationInput).result).toBe(
      "BOUND"
    );
    const numeric = clone();
    numeric.authorization.validBefore = Number(base!.authorization.validBefore);
    expect(verifyReceiptFirstV2(numeric as unknown as ReceiptFirstV2VerificationInput).result).toBe(
      "BOUND"
    );

    for (const missing of [undefined, null, ""]) {
      const testCase = clone();
      if (missing === undefined) delete testCase.authorization.validBefore;
      else testCase.authorization.validBefore = missing;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `validBefore=${String(missing)}`).toBe("AUTHORIZATION_OUTLIVES_RECEIPT");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
  });

  it("fails closed with EXPIRED for non-integer authorization.validBefore", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    for (const malformed of [" ", "1.5", "abc", "1e9", "-1", -1, 1.5, Number.NaN, {}]) {
      const testCase = structuredClone(base!) as unknown as {
        authorization: Record<string, unknown>;
        [key: string]: unknown;
      };
      testCase.authorization.validBefore = malformed;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `validBefore=${String(malformed)}`).toBe("EXPIRED");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
  });

  it("returns NOT_CANONICAL for non-finite receipt or terms numbers, after WRONG_MODE", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    expect(RECEIPT_FIRST_V2_RESULT_CODES.indexOf("NOT_CANONICAL")).toBe(
      RECEIPT_FIRST_V2_RESULT_CODES.indexOf("WRONG_MODE") + 1
    );
    const clone = () =>
      structuredClone(base!) as unknown as {
        receipt: Record<string, unknown>;
        accepted: Record<string, unknown>;
        [key: string]: unknown;
      };

    for (const nonFinite of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const receiptCase = clone();
      receiptCase.receipt.checkedAt = nonFinite;
      const receiptResult = verifyReceiptFirstV2(
        receiptCase as unknown as ReceiptFirstV2VerificationInput
      );
      expect(receiptResult.result, `receipt checkedAt=${nonFinite}`).toBe("NOT_CANONICAL");
      expect(receiptResult.ok).toBe(false);
      expect(receiptResult.bound).toBe(false);

      const termsCase = clone();
      termsCase.accepted.maxTimeoutSeconds = nonFinite;
      const termsResult = verifyReceiptFirstV2(
        termsCase as unknown as ReceiptFirstV2VerificationInput
      );
      expect(termsResult.result, `terms maxTimeoutSeconds=${nonFinite}`).toBe("NOT_CANONICAL");
      expect(termsResult.ok).toBe(false);
      expect(termsResult.bound).toBe(false);
    }

    const wrongMode = clone();
    wrongMode.receipt.mode = "nonce_first";
    wrongMode.receipt.checkedAt = Number.NaN;
    expect(
      verifyReceiptFirstV2(wrongMode as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("WRONG_MODE");
  });

  it("canonicalizes JCS decimals and refuses unsafe integers and non-ASCII keys", () => {
    expect(canonicalizeJcs({ b: 1e-7, a: 0.006999999999999999 })).toBe(
      '{"a":0.006999999999999999,"b":1e-7}'
    );
    expect(() => canonicalizeJcs({ n: 2 ** 53 + 1 })).toThrow(/integer too large/);
    expect(() => canonicalizeJcs({ "é": 1 })).toThrow(/non-ASCII key/);
  });

  it("exports policy digest and RFC 7638 thumbprint helpers", () => {
    expect(computePolicyVersion({
      intentBinding: {
        comparisons: [
          ["resource", "resource", "equals"],
          ["network", "network", "equals"],
          ["asset", "asset", "equals"],
          ["payTo", "payTo", "equals"],
          ["maxAmount", "amount", "at_least"],
        ],
      },
    })).toBe("sha256:f7ab5574a9659b916c83c0066a557546ee5c9c0ff1eecfd07fa84bacefc4cf43");
    expect(rfc7638Thumbprint({ kty: "OKP", crv: "Ed25519", x: "552VlLIoGXPqzI2s8tI_oykEVX33DehmUtMsY2qn4EA" })).toBe(
      "idr7R-tUXGqS-xCN88C9JgKqjTS03vxIGD0J9q58Pfc"
    );
    expect(publicSuffixOwner("approve.seller.example", ["com", "io", "uk", "co.uk", "github.io"])).toBe("seller.example");
    expect(publicSuffixOwner("checker-name.github.io", ["com", "io", "uk", "co.uk", "github.io"])).toBe(
      "checker-name.github.io"
    );
  });
});
