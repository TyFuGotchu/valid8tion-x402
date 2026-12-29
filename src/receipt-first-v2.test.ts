import { createHash } from "node:crypto";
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

describe("x402 receipt-first v2 conformance (suite 0436243, 87 + 12 + 6 Mode 1)", () => {
  const vectors = loadCases("vectors.json");
  const buyerList = loadCases("buyer_list.json");
  const proposed = loadCases("proposed.json");

  it("pins the vendored fixtures to suite commit 04362439795421d05427385d180f68133335126b", () => {
    const expected: Record<string, string> = {
      "vectors.json": "b42656c4be6fbd89873c3eacee9a32411614e33f1931a41f826961cb05606016",
      "buyer_list.json": "fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792",
      "proposed.json": "e67e6ae526a300b7c66cda7b9091eb89b229a5457fb01e475a46f5fef954f3c3",
    };
    for (const [file, digest] of Object.entries(expected)) {
      const raw = readFileSync(new URL(`../test-fixtures/receipt-first/${file}`, import.meta.url));
      expect(createHash("sha256").update(raw).digest("hex"), file).toBe(digest);
    }
  });

  it("vectors.json: 87 / 87 PASS", () => {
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
    expect(passed).toBe(87);
    expect(vectors).toHaveLength(87);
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
    expect(vectors.length + buyerList.length).toBe(99);
  });

  it("proposed.json: 6 / 6 PASS", () => {
    let passed = 0;
    const failures: string[] = [];
    for (const testCase of proposed) {
      const result = verifyReceiptFirstV2(testCase);
      if (result.result === testCase.expect) {
        passed += 1;
      } else {
        failures.push(`${testCase.name}: expected ${testCase.expect}, got ${result.result}`);
      }
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
    expect(failures).toEqual([]);
    expect(passed).toBe(6);
    expect(proposed).toHaveLength(6);
    expect(vectors.length + buyerList.length + proposed.length).toBe(105);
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

  it("returns AUTHORIZATION_OUTLIVES_RECEIPT for every malformed authorization.validBefore and never returns EXPIRED", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    expect(RECEIPT_FIRST_V2_RESULT_CODES as readonly string[]).not.toContain("EXPIRED");
    for (const malformed of [" ", "1.5", "abc", "1e9", "-1", -1, 1.5, Number.NaN, {}, [1], true, 2n ** 53n]) {
      const testCase = structuredClone(base!) as unknown as {
        authorization: Record<string, unknown>;
        [key: string]: unknown;
      };
      testCase.authorization.validBefore = malformed;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `validBefore=${String(malformed)}`).toBe("AUTHORIZATION_OUTLIVES_RECEIPT");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
  });

  it("returns MISSING_FIELD for non-integer checkedAt or expiry before WRONG_MODE, and NOT_CANONICAL for out-of-range numbers", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const clone = () =>
      structuredClone(base!) as unknown as {
        receipt: Record<string, unknown>;
        accepted: Record<string, unknown>;
        [key: string]: unknown;
      };

    for (const field of ["checkedAt", "expiry"] as const) {
      for (const bad of ["1798300000", "abc", 1.5, true, false, [], {}]) {
        const testCase = clone();
        testCase.receipt[field] = bad;
        expect(
          verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput).result,
          `${field}=${String(bad)}`
        ).toBe("MISSING_FIELD");
      }
      const wrongMode = clone();
      wrongMode.receipt.mode = "other";
      wrongMode.receipt[field] = "1798300000";
      expect(
        verifyReceiptFirstV2(wrongMode as unknown as ReceiptFirstV2VerificationInput).result,
        `${field} string before WRONG_MODE`
      ).toBe("MISSING_FIELD");

      for (const huge of [2 ** 53, 2 ** 53 + 1, -(2 ** 53), Number.POSITIVE_INFINITY, Number.NaN]) {
        const testCase = clone();
        testCase.receipt[field] = huge;
        const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
        expect(result.result, `${field}=${String(huge)}`).toBe("NOT_CANONICAL");
        expect(result.ok).toBe(false);
        expect(result.bound).toBe(false);
      }
      const wrongModeHuge = clone();
      wrongModeHuge.receipt.mode = "other";
      wrongModeHuge.receipt[field] = 2 ** 53 + 1;
      expect(
        verifyReceiptFirstV2(wrongModeHuge as unknown as ReceiptFirstV2VerificationInput).result
      ).toBe("WRONG_MODE");
    }
  });

  it("requires the exact lowercase termsHash", () => {
    const base = vectors.find((testCase) => testCase.name === "terms_hash_uppercase");
    expect(base).toBeDefined();
    expect(base!.expect).toBe("TERMS_MISMATCH");
    expect(verifyReceiptFirstV2(base!).result).toBe("TERMS_MISMATCH");
  });

  it("returns NOT_CANONICAL for non-finite and unsafe receipt or terms numbers, after WRONG_MODE", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    expect(RECEIPT_FIRST_V2_RESULT_CODES.indexOf("NOT_CANONICAL")).toBe(
      RECEIPT_FIRST_V2_RESULT_CODES.indexOf("WRONG_MODE") + 1
    );
    const clone = () =>
      structuredClone(base!) as unknown as {
        receipt: Record<string, unknown>;
        accepted: Record<string, unknown>;
        authorization: Record<string, unknown>;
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

    for (const unsafe of [2 ** 53, 2 ** 53 + 1, -(2 ** 53), -(2 ** 53) - 1]) {
      const receiptCase = clone();
      receiptCase.receipt.note = unsafe;
      receiptCase.authorization.nonce = `0x${"0".repeat(64)}`;
      const receiptResult = verifyReceiptFirstV2(
        receiptCase as unknown as ReceiptFirstV2VerificationInput
      );
      expect(receiptResult.result, `receipt note=${unsafe}`).toBe("NOT_CANONICAL");
      expect(receiptResult.ok).toBe(false);

      const termsCase = clone();
      termsCase.accepted.extra = { ...(termsCase.accepted.extra as Record<string, unknown>), limit: unsafe };
      termsCase.authorization.nonce = `0x${"0".repeat(64)}`;
      const termsResult = verifyReceiptFirstV2(
        termsCase as unknown as ReceiptFirstV2VerificationInput
      );
      expect(termsResult.result, `terms limit=${unsafe}`).toBe("NOT_CANONICAL");
      expect(termsResult.ok).toBe(false);
    }

    for (const surrogate of ["\ud800", "\udc00", "a\ud800b", "a\udc00b"]) {
      const receiptCase = clone();
      receiptCase.receipt.note = surrogate;
      expect(
        verifyReceiptFirstV2(receiptCase as unknown as ReceiptFirstV2VerificationInput).result,
        `receipt note=${JSON.stringify(surrogate)}`
      ).toBe("NOT_CANONICAL");

      const termsCase = clone();
      termsCase.accepted.extra = {
        ...(termsCase.accepted.extra as Record<string, unknown>),
        label: surrogate,
      };
      expect(
        verifyReceiptFirstV2(termsCase as unknown as ReceiptFirstV2VerificationInput).result,
        `terms label=${JSON.stringify(surrogate)}`
      ).toBe("NOT_CANONICAL");
    }

    const wrongMode = clone();
    wrongMode.receipt.mode = "nonce_first";
    wrongMode.receipt.checkedAt = 2 ** 53 + 1;
    expect(
      verifyReceiptFirstV2(wrongMode as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("WRONG_MODE");
  });

  it("canonicalizes JCS decimals, rejects unsafe numbers and unpaired surrogates, and sorts UTF-16 keys", () => {
    expect(canonicalizeJcs({ b: 1e-7, a: 0.006999999999999999 })).toBe(
      '{"a":0.006999999999999999,"b":1e-7}'
    );
    expect(() => canonicalizeJcs({ n: 2 ** 53 })).toThrow(/integer too large/);
    expect(() => canonicalizeJcs({ n: 2 ** 53 + 1 })).toThrow(/integer too large/);
    expect(() => canonicalizeJcs({ n: -(2 ** 53) })).toThrow(/integer too large/);
    expect(() => canonicalizeJcs({ n: Number.POSITIVE_INFINITY })).toThrow(/Non-finite/);
    expect(() => canonicalizeJcs({ n: Number.NaN })).toThrow(/Non-finite/);
    expect(() => canonicalizeJcs({ n: 2n ** 53n })).toThrow(/integer too large/);

    expect(canonicalizeJcs({ "é": 1, z: 2 })).toBe('{"z":2,"é":1}');
    expect(canonicalizeJcs({ "\uFB33": 1, "\u{1F600}": 2 })).toBe(
      '{"\u{1F600}":2,"\uFB33":1}'
    );
    expect(canonicalizeJcs({ x: "\u{1F600}" })).toBe('{"x":"\u{1F600}"}');
    for (const bad of ["\ud800", "\udc00", "x\ud800", "x\udc00y"]) {
      expect(() => canonicalizeJcs({ x: bad })).toThrow(/surrogate/);
      expect(() => canonicalizeJcs({ [bad]: 1 })).toThrow(/surrogate/);
    }
  });

  it("pins src/receipt-first-v2.ts after Phase 1 so later phases do not edit the verifier", () => {
    const raw = readFileSync(new URL("./receipt-first-v2.ts", import.meta.url));
    expect(createHash("sha256").update(raw).digest("hex")).toBe(
      "24e36f7d57c9cb887d1345aa29432a5a7e6c751caa71e3ce72d8153b994f155a"
    );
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
