import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  RECEIPT_FIRST_V2_RESULT_CODES,
  canonicalizeJcs,
  computePolicyVersion,
  parsePrecheckPolicyResponse,
  policyFromBody,
  publicSuffixOwner,
  rfc7638Thumbprint,
  verifyPrecheckReceiptRemote,
  verifyReceiptFirstV2,
  verifyReceiptFirstV2PreSettlement,
  type ReceiptFirstV2PreSettlementInput,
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

describe("x402 receipt-first v2 conformance (suite 3282f25, 109 + 12 + 4 Mode 1, plus 6 proposed)", () => {
  const vectors = loadCases("vectors.json");
  const buyerList = loadCases("buyer_list.json");
  const policyFetch = loadCases("policy_fetch.json");
  const proposed = loadCases("proposed.json");

  it("pins the vendored fixtures to suite commit 3282f25617e236460fcae8831b8d3b1e2ad1264c", () => {
    const expected: Record<string, string> = {
      "vectors.json": "319c7c44917dd27dad38b4aa5db861903a86a039d43ae3110151861dbc14df5d",
      "buyer_list.json": "fc33a78a82adab436aef992344607e2dbaf1a44a4c8d5422f99adc794ed97792",
      "policy_fetch.json": "48b65caf5572137b7f1fe7314616bc157775c69269659217cc9c2205c8d2bc45",
      "proposed.json": "56865cb7327b94ccc3547729d0786c1b3d00e5a4fe83363ae032a595f48a676e",
    };
    for (const [file, digest] of Object.entries(expected)) {
      const raw = readFileSync(new URL(`../test-fixtures/receipt-first/${file}`, import.meta.url));
      expect(createHash("sha256").update(raw).digest("hex"), file).toBe(digest);
    }
  });

  it("vectors.json: 109 / 109 PASS", () => {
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
    expect(passed).toBe(109);
    expect(vectors).toHaveLength(109);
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

  it("policy_fetch.json: 4 / 4 PASS", () => {
    let passed = 0;
    const failures: string[] = [];
    for (const testCase of policyFetch) {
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
    console.log(`policy_fetch.json: ${passed} / ${policyFetch.length} PASS`);
    console.log(
      `Total pinned: ${vectors.length + buyerList.length + policyFetch.length} / ${
        vectors.length + buyerList.length + policyFetch.length
      } PASS`
    );
    expect(failures).toEqual([]);
    expect(passed).toBe(4);
    expect(policyFetch).toHaveLength(4);
    expect(vectors.length + buyerList.length + policyFetch.length).toBe(125);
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
      if (testCase.expect !== "BOUND") {
        expect(result.ok).toBe(false);
        expect(result.bound).toBe(false);
      }
    }
    expect(failures).toEqual([]);
    expect(passed).toBe(6);
    expect(proposed).toHaveLength(6);
    expect(
      vectors.length + buyerList.length + policyFetch.length + proposed.length
    ).toBe(131);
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
    for (const malformed of [" ", "1.5", "abc", "1e9", "-1", -1, 1.5, Number.NaN, {}, [1], true, 2n ** 53n, 2 ** 53, 2 ** 53 + 1, -(2 ** 53), Number.POSITIVE_INFINITY]) {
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

  it("pins src/receipt-first-v2.ts after the 0.9.1 non-finite clock patch", () => {
    const raw = readFileSync(new URL("./receipt-first-v2.ts", import.meta.url));
    expect(createHash("sha256").update(raw).digest("hex")).toBe(
      "cb4a4cffd0c89842b0e4e4cd4636c697d6665931c802077ac6c49a477d0b93ca"
    );
  });

  it("accepts equivalent JSON timestamp spellings and rejects a fractional timestamp", () => {
    const rawFile = readFileSync(
      new URL("../test-fixtures/receipt-first/vectors.json", import.meta.url),
      "utf8"
    );
    const marker = '"name": "bound"';
    const markerIndex = rawFile.indexOf(marker);
    expect(markerIndex).toBeGreaterThan(0);
    const start = rawFile.lastIndexOf("{", markerIndex);
    let depth = 0;
    let inString = false;
    let escaped = false;
    let end = start;
    for (let index = start; index < rawFile.length; index += 1) {
      const char = rawFile[index];
      if (inString) {
        if (escaped) escaped = false;
        else if (char === "\\") escaped = true;
        else if (char === '"') inString = false;
        continue;
      }
      if (char === '"') inString = true;
      else if (char === "{") depth += 1;
      else if (char === "}") {
        depth -= 1;
        if (depth === 0) {
          end = index + 1;
          break;
        }
      }
    }
    const rawBound = rawFile.slice(start, end);
    const variants: Array<[string, string[]]> = [
      ["checkedAt", ["1798300000.0", "1798300000.00", "1.798300000e9"]],
      ["expiry", ["1798300300.0", "1798300300.00", "1.798300300e9"]],
    ];
    for (const [field, literals] of variants) {
      const pattern = new RegExp(`"${field}":\\s*\\d+`);
      expect(pattern.test(rawBound), field).toBe(true);
      for (const literal of literals) {
        const modified = rawBound.replace(pattern, `"${field}": ${literal}`);
        const parsed = JSON.parse(modified) as unknown as ReceiptFirstV2VerificationInput;
        expect(verifyReceiptFirstV2(parsed).result, `${field}=${literal}`).toBe("BOUND");
      }
      const fractional = field === "checkedAt" ? "1798300000.5" : "1798300300.5";
      const modifiedFractional = rawBound.replace(pattern, `"${field}": ${fractional}`);
      const parsedFractional = JSON.parse(
        modifiedFractional
      ) as unknown as ReceiptFirstV2VerificationInput;
      expect(verifyReceiptFirstV2(parsedFractional).result, `${field}=${fractional}`).toBe(
        "MISSING_FIELD"
      );
    }
  });

  it("returns MISSING_FIELD for every malformed settledAt and keeps an integral settledAt", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    expect(verifyReceiptFirstV2(structuredClone(base!)).result).toBe("BOUND");
    const invalid: unknown[] = [
      "soon",
      undefined,
      null,
      1798300060.5,
      "1798300060",
      [1798300060],
      true,
      {},
      Number.NaN,
    ];
    for (const settledAt of invalid) {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      if (settledAt === undefined) delete testCase.settledAt;
      else testCase.settledAt = settledAt;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `settledAt=${String(settledAt)}`).toBe("MISSING_FIELD");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
    const fractionalLiteral = structuredClone(base!) as unknown as Record<string, unknown>;
    fractionalLiteral.settledAt = 1798300060.0;
    expect(
      verifyReceiptFirstV2(fractionalLiteral as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("BOUND");
  });

  it("treats non-finite settledAt as outside the receipt window and keeps NaN as MISSING_FIELD", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    for (const settledAt of [Number.NaN, "soon", null, 1798300060.5, true, {}, []]) {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      testCase.settledAt = settledAt;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `settledAt=${String(settledAt)}`).toBe("MISSING_FIELD");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
    for (const settledAt of [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      testCase.settledAt = settledAt;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, `settledAt=${String(settledAt)}`).toBe("OUTSIDE_RECEIPT_WINDOW");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
    const rawText = JSON.stringify(structuredClone(base!)).replace(
      /"settledAt":\s*\d+/,
      '"settledAt": 1e400'
    );
    const parsed = JSON.parse(rawText) as unknown as ReceiptFirstV2VerificationInput;
    expect(parsed.settledAt).toBe(Number.POSITIVE_INFINITY);
    expect(verifyReceiptFirstV2(parsed).result).toBe("OUTSIDE_RECEIPT_WINDOW");
  });

  it("returns ISSUER_NOT_ALLOWED for every non-array acceptedKeys and never throws", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const thumbprint = verifyReceiptFirstV2(structuredClone(base!)).keyThumbprint;
    expect(typeof thumbprint).toBe("string");
    const inputs: Array<[string, unknown]> = [
      ["string thumbprint", thumbprint],
      ["JSON list text", JSON.stringify([thumbprint])],
      ["number", 1],
      ["boolean", true],
      ["object", { key: thumbprint }],
    ];
    for (const [label, acceptedKeys] of inputs) {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      testCase.acceptedKeys = acceptedKeys;
      const result = verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput);
      expect(result.result, label).toBe("ISSUER_NOT_ALLOWED");
      expect(result.ok).toBe(false);
      expect(result.bound).toBe(false);
    }
  });

  it("returns MISSING_FIELD for each absent context key and keeps present-null results", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    for (const key of [
      "accepted",
      "authorization",
      "requestedUrl",
      "jwks",
      "policyObject",
      "publicSuffixes",
    ]) {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      delete testCase[key];
      expect(
        verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput).result,
        `missing ${key}`
      ).toBe("MISSING_FIELD");
      const undefinedCase = structuredClone(base!) as unknown as Record<string, unknown>;
      undefinedCase[key] = undefined;
      expect(
        verifyReceiptFirstV2(undefinedCase as unknown as ReceiptFirstV2VerificationInput).result,
        `${key}=undefined`
      ).toBe("MISSING_FIELD");
    }
    const nullPolicy = structuredClone(base!) as unknown as Record<string, unknown>;
    nullPolicy.policyObject = null;
    expect(
      verifyReceiptFirstV2(nullPolicy as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("POLICY_UNAVAILABLE");
    const nullJwks = structuredClone(base!) as unknown as Record<string, unknown>;
    nullJwks.jwks = null;
    expect(
      verifyReceiptFirstV2(nullJwks as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("KEY_NOT_PUBLISHED");
    const nullUrl = structuredClone(base!) as unknown as Record<string, unknown>;
    nullUrl.requestedUrl = null;
    expect(verifyReceiptFirstV2(nullUrl as unknown as ReceiptFirstV2VerificationInput).result).toBe(
      "RESOURCE_MISMATCH"
    );
    const nullAccepted = structuredClone(base!) as unknown as Record<string, unknown>;
    nullAccepted.accepted = null;
    expect(
      verifyReceiptFirstV2(nullAccepted as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("TERMS_MISMATCH");
    const nullAuthorization = structuredClone(base!) as unknown as Record<string, unknown>;
    nullAuthorization.authorization = null;
    expect(
      verifyReceiptFirstV2(nullAuthorization as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("NONCE_NOT_RECEIPT_DIGEST");
    const nullSuffixes = structuredClone(base!) as unknown as Record<string, unknown>;
    nullSuffixes.publicSuffixes = null;
    expect(
      verifyReceiptFirstV2(nullSuffixes as unknown as ReceiptFirstV2VerificationInput).result
    ).toBe("BOUND");
  });

  it("maps policy values: non-JSON string and other objects mismatch, pretty parsed object binds, null unavailable", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const withPolicy = (policyObject: unknown) => {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      testCase.policyObject = policyObject;
      return verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput).result;
    };
    expect(withPolicy("{not json")).toBe("POLICY_MISMATCH");
    expect(withPolicy({ rotated: true })).toBe("POLICY_MISMATCH");
    expect(withPolicy(null)).toBe("POLICY_UNAVAILABLE");
    const prettyParsed = JSON.parse(JSON.stringify(base!.policyObject, null, 2)) as unknown;
    expect(withPolicy(prettyParsed)).toBe("BOUND");

    // policyBody is the text of a 200 response; the verifier parses it.
    const withBody = (body: unknown) => {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      delete testCase.policyObject;
      testCase.policyBody = body;
      return verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput).result;
    };
    expect(withBody(JSON.stringify(base!.policyObject, null, 2))).toBe("BOUND");
    expect(withBody("{not json")).toBe("POLICY_MISMATCH");
    expect(withBody(JSON.stringify({ rotated: true }))).toBe("POLICY_MISMATCH");
    expect(withBody("null")).toBe("POLICY_UNAVAILABLE");
    expect(policyFromBody("{not json")).toBeNaN();
    expect(policyFromBody("null")).toBeNull();
    expect(policyFromBody(JSON.stringify({ a: 1 }))).toEqual({ a: 1 });
  });

  it("matches payment value and authorization fields only for safe-integer JSON numbers", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const clone = () =>
      structuredClone(base!) as unknown as {
        authorization: Record<string, unknown>;
        accepted: Record<string, unknown>;
        [key: string]: unknown;
      };
    for (const name of ["value_rounds_to_amount", "value_too_large_as_a_number"]) {
      const valueCase = proposed.find((testCase) => testCase.name === name);
      expect(valueCase, name).toBeDefined();
      expect(verifyReceiptFirstV2(valueCase!).result, name).toBe("PAYMENT_NOT_TERMS");
    }
    const stringValueCase = proposed.find((testCase) => testCase.name === "value_large_as_a_string");
    expect(stringValueCase).toBeDefined();
    expect(verifyReceiptFirstV2(stringValueCase!).result).toBe("BOUND");
    // A decimal string amount still compares as text.
    const stringAmount = clone();
    stringAmount.authorization.value = "10000";
    expect(verifyReceiptFirstV2(stringAmount as unknown as ReceiptFirstV2VerificationInput).result).toBe(
      "BOUND"
    );
    for (const field of ["nonce", "from", "to"] as const) {
      for (const huge of [2 ** 53, 2 ** 53 + 1, Number.POSITIVE_INFINITY, Number.NaN]) {
        const testCase = clone();
        testCase.authorization[field] = huge;
        const expected = field === "nonce" ? "NONCE_NOT_RECEIPT_DIGEST" : field === "from" ? "PAYER_MISMATCH" : "PAYMENT_NOT_TERMS";
        expect(
          verifyReceiptFirstV2(testCase as unknown as ReceiptFirstV2VerificationInput).result,
          `${field}=${String(huge)}`
        ).toBe(expected);
      }
    }
  });

  it("never throws on throwing proxies, revoked proxies and throwing getters", () => {
    const throwing = new Proxy(
      {},
      {
        get() {
          throw new Error("boom");
        },
        has() {
          throw new Error("boom");
        },
        getOwnPropertyDescriptor() {
          throw new Error("boom");
        },
        ownKeys() {
          throw new Error("boom");
        },
      }
    );
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    const getter = {} as Record<string, unknown>;
    Object.defineProperty(getter, "receipt", {
      get() {
        throw new Error("boom");
      },
    });
    for (const input of [throwing, revoked.proxy, getter, null, undefined]) {
      let result: ReturnType<typeof verifyReceiptFirstV2> | undefined;
      expect(() => {
        result = verifyReceiptFirstV2(input as unknown as ReceiptFirstV2VerificationInput);
      }).not.toThrow();
      expect(result).toBeDefined();
      expect(RECEIPT_FIRST_V2_RESULT_CODES as readonly string[]).toContain(result!.result);
    }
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

  it("pre-settlement mode uses now without a lower bound and rejects malformed now", () => {
    const base = vectors.find((testCase) => testCase.expect === "BOUND");
    expect(base).toBeDefined();
    const preInput = (now: unknown) => {
      const testCase = structuredClone(base!) as unknown as Record<string, unknown>;
      delete testCase.settledAt;
      testCase.now = now;
      return testCase as unknown as ReceiptFirstV2PreSettlementInput;
    };
    expect(verifyReceiptFirstV2PreSettlement(preInput(base!.settledAt as number)).result).toBe("BOUND");
    expect(
      verifyReceiptFirstV2PreSettlement(preInput((base!.receipt as { checkedAt: number }).checkedAt - 50)).result
    ).toBe("BOUND");
    expect(
      verifyReceiptFirstV2PreSettlement(preInput((base!.receipt as { expiry: number }).expiry)).result
    ).toBe("BOUND");
    expect(
      verifyReceiptFirstV2PreSettlement(preInput((base!.receipt as { expiry: number }).expiry + 1)).result
    ).toBe("OUTSIDE_RECEIPT_WINDOW");
    expect(
      verifyReceiptFirstV2PreSettlement(preInput(Number.NEGATIVE_INFINITY)).result
    ).toBe("BOUND");
    expect(
      verifyReceiptFirstV2PreSettlement(preInput(Number.POSITIVE_INFINITY)).result
    ).toBe("OUTSIDE_RECEIPT_WINDOW");
    for (const bad of [undefined, null, "1798300060", 1.5, Number.NaN, true, [], {}]) {
      const result = verifyReceiptFirstV2PreSettlement(preInput(bad));
      expect(result.result, `now=${String(bad)}`).toBe("MISSING_FIELD");
    }
  });

  it("parses content-addressed policy responses and maps failures", () => {
    const policy = { rotation: ["a", "b"] };
    const version = computePolicyVersion(policy);
    const pretty = JSON.stringify(policy, null, 2);
    expect(parsePrecheckPolicyResponse(200, pretty, version)).toEqual({ ok: true, policyObject: policy });
    expect(parsePrecheckPolicyResponse(404, "", version)).toEqual({ ok: false, code: "POLICY_UNAVAILABLE" });
    expect(parsePrecheckPolicyResponse(200, "null", version)).toEqual({ ok: false, code: "POLICY_UNAVAILABLE" });
    expect(parsePrecheckPolicyResponse(200, "{not json", version).ok).toBe(false);
    expect(parsePrecheckPolicyResponse(200, "{}", version)).toEqual({ ok: false, code: "POLICY_MISMATCH" });
    expect(parsePrecheckPolicyResponse(200, pretty, computePolicyVersion({ other: 1 }))).toEqual({
      ok: false,
      code: "POLICY_MISMATCH",
    });
  });

  it("verifies remotely with stub HTTPS jwks and policy fetches", async () => {
    const raw = readFileSync(new URL("../test-fixtures/receipt-first/vectors.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw) as { cases: Array<Record<string, unknown>> };
    const bound = parsed.cases.find((entry) => entry.expect === "BOUND")!;
    const receipt = bound.receipt as Record<string, unknown>;
    const issuer = String(receipt.issuer);
    const policyObject = bound.policyObject;
    const version = String((receipt.intentBinding as { policyVersion: string }).policyVersion);
    const hex = version.slice("sha256:".length);
    const calls: string[] = [];
    let policyMode: "ok" | "missing" | "invalid" = "ok";
    const fakeFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      calls.push(url);
      if (url === `${issuer}/.well-known/jwks.json`) {
        return new Response(JSON.stringify(bound.jwks), { status: 200 });
      }
      if (url === `${issuer}/.well-known/precheck-policy/${hex}.json`) {
        if (policyMode === "missing") return new Response("not found", { status: 404 });
        if (policyMode === "invalid") return new Response("{oops", { status: 200 });
        return new Response(JSON.stringify(policyObject, null, 2), { status: 200 });
      }
      return new Response("unexpected", { status: 500 });
    }) as typeof fetch;

    const baseRemote: Record<string, unknown> = { ...bound };
    delete baseRemote.jwks;
    delete baseRemote.policyObject;
    const post = await verifyPrecheckReceiptRemote(baseRemote as unknown as ReceiptFirstV2VerificationInput, {
      fetch: fakeFetch,
    });
    expect(post.result).toBe("BOUND");
    expect(post.jwks).toEqual(bound.jwks);
    expect(calls).toContain(`${issuer}/.well-known/jwks.json`);
    expect(calls).toContain(`${issuer}/.well-known/precheck-policy/${hex}.json`);

    const preRemote: Record<string, unknown> = { ...baseRemote };
    delete preRemote.settledAt;
    preRemote.now = (receipt.checkedAt as number) + 5;
    const pre = await verifyPrecheckReceiptRemote(preRemote as unknown as ReceiptFirstV2PreSettlementInput, {
      fetch: fakeFetch,
    });
    expect(pre.result).toBe("BOUND");

    policyMode = "missing";
    expect((await verifyPrecheckReceiptRemote(baseRemote as never, { fetch: fakeFetch })).result).toBe(
      "POLICY_UNAVAILABLE"
    );
    policyMode = "invalid";
    expect((await verifyPrecheckReceiptRemote(baseRemote as never, { fetch: fakeFetch })).result).toBe(
      "POLICY_MISMATCH"
    );

    const failingFetch = (async () => {
      throw new Error("network down");
    }) as typeof fetch;
    const failed = await verifyPrecheckReceiptRemote(baseRemote as never, { fetch: failingFetch });
    expect(failed.result).toBe("KEY_NOT_PUBLISHED");
  });
});
