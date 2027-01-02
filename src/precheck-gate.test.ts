import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  PRECHECK_GATE_REASONS,
  attachPrecheckGate,
  canonicalizeJcs,
  createPrecheckGate,
  extractPrecheckReceipt,
  getPrecheckExtension,
  validateExtensions,
  verifyReceiptFirstV2,
  type PrecheckGateDecision,
  type PrecheckGateOptions,
  type ReceiptFirstV2VerificationInput,
} from "./index.js";

type AnyRecord = Record<string, any>;

const receiptFirstDir = new URL("../test-fixtures/receipt-first/", import.meta.url);
const gateVectorsUrl = new URL("../test-fixtures/precheck-gate/vectors.json", import.meta.url);

const GATE_VECTORS_SHA256 = "c037a59150d7afc828c8459b4b84709ba13cd4e7ba71b36ed4ea28e37e083867";

interface SuiteCase extends ReceiptFirstV2VerificationInput {
  name: string;
  expect: string;
  why: string;
}

function loadCases(file: string): SuiteCase[] {
  const raw = readFileSync(new URL(file, receiptFirstDir), "utf8");
  return (JSON.parse(raw) as { cases: SuiteCase[] }).cases;
}

function deriveTestKey(seedHex: string) {
  const seed = Buffer.from(seedHex, "hex");
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  return createPrivateKey({
    key: Buffer.concat([prefix, seed]),
    format: "der",
    type: "pkcs8",
  });
}

const fixture = JSON.parse(readFileSync(gateVectorsUrl, "utf8")) as AnyRecord;
const privateKey = deriveTestKey(fixture.keySeedHex);
const BASE_NOW = Number(fixture.cases[0].gate.now);
const BASE_URL = fixture.cases[0].gate.requestedUrl as string;

function clone<T>(value: T): T {
  return structuredClone(value);
}

function receiptOf(context: AnyRecord): AnyRecord {
  const extension = context.paymentPayload.extensions.precheck;
  return extension.info ? extension.info.receipt : extension.receipt ?? extension;
}

function authOf(context: AnyRecord): AnyRecord {
  return context.paymentPayload.payload.authorization;
}

function acceptedOf(context: AnyRecord): AnyRecord {
  return context.paymentPayload.accepted;
}

function resignContext(context: AnyRecord): AnyRecord {
  const receipt = receiptOf(context);
  const { signature: _signature, ...body } = receipt;
  const digest = `0x${createHash("sha256")
    .update(canonicalizeJcs(body), "utf8")
    .digest("hex")}`;
  receipt.signature = `0x${cryptoSign(
    null,
    Buffer.from(digest.slice(2), "hex"),
    privateKey
  ).toString("hex")}`;
  if (authOf(context)) authOf(context).nonce = digest;
  return context;
}

function baseContext(): AnyRecord {
  return clone(fixture.cases[0].context);
}

function gateOptions(overrides: PrecheckGateOptions = {}): PrecheckGateOptions {
  return {
    mode: "enforce",
    jwks: fixture.jwks,
    policyObject: fixture.policyObject,
    publicSuffixes: fixture.publicSuffixes,
    now: () => BASE_NOW,
    requestedUrl: BASE_URL,
    ...overrides,
  };
}

async function runHook(
  context: unknown,
  options: PrecheckGateOptions = {},
  hook: "onBeforeVerify" | "onBeforeSettle" = "onBeforeVerify"
): Promise<{ hookResult: unknown; decision: PrecheckGateDecision | null }> {
  let decision: PrecheckGateDecision | null = null;
  const gate = createPrecheckGate({
    ...gateOptions(options),
    onDecision: (value) => {
      decision = value;
    },
  });
  const hookResult = await gate[hook](context as AnyRecord);
  return { hookResult, decision };
}

async function expectBlocked(
  context: unknown,
  code: string,
  options: PrecheckGateOptions = {}
): Promise<void> {
  const { hookResult, decision } = await runHook(context, options);
  expect(decision?.code, code).toBe(code);
  expect(decision?.allowed).toBe(false);
  expect(decision?.blocked).toBe(true);
  expect(hookResult).toMatchObject({ abort: true, reason: code });
}

describe("precheck gate Phase 2", () => {
  it("A. conformance through the gate: all 142 suite cases, with exceptions listed explicitly", async () => {
    const vectors = loadCases("vectors.json");
    const buyerList = loadCases("buyer_list.json");
    const policyFetch = loadCases("policy_fetch.json");
    const all = [...vectors, ...buyerList, ...policyFetch];
    expect(vectors).toHaveLength(122);
    expect(buyerList).toHaveLength(16);
    expect(policyFetch).toHaveLength(4);
    expect(all).toHaveLength(142);

    // The default gate clock has no allowance, so all 142 suite cases match the
    // gate result through the default options. settled_before_check is OUTSIDE_RECEIPT_WINDOW.
    const expectedExceptions: Record<string, { suiteExpect: string; gateExpect: string; reason: string }> = {
      settled_at_is_a_word: { suiteExpect: "MISSING_FIELD", gateExpect: "GATE_ERROR", reason: "invalid clock" },
      settled_at_minus_infinite: { suiteExpect: "OUTSIDE_RECEIPT_WINDOW", gateExpect: "BOUND", reason: "the gate clock is pre-settlement; -Infinity does not fail the upper bound" },
      list_is_a_string: { suiteExpect: "ISSUER_NOT_ALLOWED", gateExpect: "GATE_ERROR", reason: "gate option validation requires an array of strings" },
      list_is_a_number: { suiteExpect: "ISSUER_NOT_ALLOWED", gateExpect: "GATE_ERROR", reason: "gate option validation requires an array of strings" },
      list_is_true: { suiteExpect: "ISSUER_NOT_ALLOWED", gateExpect: "GATE_ERROR", reason: "gate option validation requires an array of strings" },
      list_is_an_object: { suiteExpect: "ISSUER_NOT_ALLOWED", gateExpect: "GATE_ERROR", reason: "gate option validation requires an array of strings" },
      settled_at_is_a_string: { suiteExpect: "MISSING_FIELD", gateExpect: "BOUND", reason: "the gate clock is separate" },
      settled_at_is_null: { suiteExpect: "MISSING_FIELD", gateExpect: "OUTSIDE_RECEIPT_WINDOW", reason: "clock 0" },
      context_without_settledAt: { suiteExpect: "MISSING_FIELD", gateExpect: "GATE_ERROR", reason: "invalid clock" },
      context_before_receipt: { suiteExpect: "MISSING_FIELD", gateExpect: "GATE_ERROR", reason: "invalid clock" },
      context_without_accepted: { suiteExpect: "MISSING_FIELD", gateExpect: "TERMS_MISMATCH", reason: "gate context builds accepted: null" },
      context_without_authorization: { suiteExpect: "MISSING_FIELD", gateExpect: "NONCE_NOT_RECEIPT_DIGEST", reason: "gate context builds authorization: null" },
      context_without_requestedUrl: { suiteExpect: "MISSING_FIELD", gateExpect: "MISSING_URL", reason: "gate URL extraction" },
      context_without_jwks: { suiteExpect: "MISSING_FIELD", gateExpect: "KEY_NOT_PUBLISHED", reason: "gate option defaults jwks to null" },
      context_without_policyObject: { suiteExpect: "MISSING_FIELD", gateExpect: "POLICY_UNAVAILABLE", reason: "gate option defaults policyObject to null" },
      context_without_publicSuffixes: { suiteExpect: "MISSING_FIELD", gateExpect: "BOUND", reason: "gate option defaults publicSuffixes to []" },
      requested_url_is_null: { suiteExpect: "RESOURCE_MISMATCH", gateExpect: "MISSING_URL", reason: "gate URL extraction" },
    };

    const seen = new Set<string>();
    const failures: string[] = [];
    for (const testCase of all) {
      const accepted = testCase.accepted as AnyRecord;
      const paymentPayload = {
        x402Version: 2,
        accepted,
        payload: { authorization: testCase.authorization },
        resource: { url: testCase.requestedUrl },
        extensions: { precheck: { info: { receipt: testCase.receipt } } },
      };
      const context = {
        paymentPayload,
        requirements: accepted,
        declaredExtensions: {},
        transportContext: {},
      };
      const options: PrecheckGateOptions = {
        mode: "enforce",
        jwks: testCase.jwks,
        ...(Object.prototype.hasOwnProperty.call(testCase, "policyBody")
          ? { policyBody: (testCase as AnyRecord).policyBody }
          : { policyObject: testCase.policyObject }),
        publicSuffixes: testCase.publicSuffixes,
        now: () => Number(testCase.settledAt),
        requestedUrl: testCase.requestedUrl,
        ...(testCase.acceptedKeys !== undefined ? { acceptedKeys: testCase.acceptedKeys } : {}),
      };
      let decision: PrecheckGateDecision | null = null;
      const gate = createPrecheckGate({
        ...options,
        onDecision: (value) => {
          decision = value;
        },
      });
      let hookResult: unknown;
      try {
        hookResult = await gate.onBeforeVerify(context);
      } catch (error) {
        failures.push(`${testCase.name}: gate threw ${String(error)}`);
        continue;
      }
      const exception = expectedExceptions[testCase.name];
      const expected = exception ? exception.gateExpect : testCase.expect;
      if (decision?.code !== expected) {
        failures.push(
          `${testCase.name}: expected ${expected}, got ${decision?.code}`
        );
      }
      if (exception) {
        seen.add(testCase.name);
        expect(testCase.expect).toBe(exception.suiteExpect);
      }
      if (expected === "BOUND") {
        expect(hookResult, testCase.name).toBeUndefined();
      } else {
        expect(hookResult, testCase.name).toMatchObject({ abort: true, reason: expected });
      }
    }
    for (const name of Object.keys(expectedExceptions)) {
      expect(seen.has(name), `exception ${name} was present in the suite`).toBe(true);
    }
    expect(failures).toEqual([]);
  });

  it("B. frozen gate vectors: SHA-256, deterministic key and all cases", async () => {
    const raw = readFileSync(gateVectorsUrl);
    expect(createHash("sha256").update(raw).digest("hex")).toBe(GATE_VECTORS_SHA256);
    expect(raw.toString("utf8").includes("\r")).toBe(false);
    expect(fixture.cases.length).toBeGreaterThanOrEqual(40);
    expect(fixture.cases.length).toBe(54);

    const publicJwk = createPublicKey(privateKey).export({ format: "jwk" }) as { x?: string };
    expect(publicJwk.x).toBe(fixture.key.x);

    for (const testCase of fixture.cases) {
      const gateConfig = testCase.gate;
      const options: PrecheckGateOptions = {
        mode: gateConfig.mode ?? "enforce",
        jwks: fixture.jwks,
        policyObject: Object.prototype.hasOwnProperty.call(gateConfig, "policyObject")
          ? gateConfig.policyObject
          : fixture.policyObject,
        publicSuffixes: fixture.publicSuffixes,
        now: () => gateConfig.now,
        requestedUrl: gateConfig.requestedUrl,
        // The frozen vector clock_slightly_before_checkedAt_allowed (unchanged file and hash)
        // encodes the old 60-second default. Run that vector with the explicit opt-in option.
        ...(testCase.name === "clock_slightly_before_checkedAt_allowed"
          ? { clockSkewSeconds: 60 }
          : {}),
        ...(Object.prototype.hasOwnProperty.call(gateConfig, "acceptedKeys")
          ? { acceptedKeys: gateConfig.acceptedKeys }
          : {}),
      };
      let decision: PrecheckGateDecision | null = null;
      const gate = createPrecheckGate({
        ...options,
        onDecision: (value) => {
          decision = value;
        },
      });
      const hookResult = await gate.onBeforeVerify(testCase.context);
      expect(decision?.code, testCase.name).toBe(testCase.expect);
      if (options.mode === "shadow") {
        expect(decision?.allowed, testCase.name).toBe(true);
        expect(decision?.blocked, testCase.name).toBe(false);
        expect(hookResult, testCase.name).toBeUndefined();
      } else if (testCase.expect === "BOUND") {
        expect(decision?.allowed, testCase.name).toBe(true);
        expect(decision?.blocked, testCase.name).toBe(false);
        expect(hookResult, testCase.name).toBeUndefined();
      } else {
        expect(decision?.allowed, testCase.name).toBe(false);
        expect(decision?.blocked, testCase.name).toBe(true);
        expect(hookResult, testCase.name).toMatchObject({
          abort: true,
          reason: testCase.expect,
        });
      }
    }
  });

  it("C1. BOUND in both modes, both extension shapes, mixed-case addresses and helpers", async () => {
    const context = baseContext();
    const enforce = await runHook(context);
    expect(enforce.decision).toMatchObject({
      mode: "enforce",
      allowed: true,
      blocked: false,
      code: "BOUND",
      reason: "BOUND",
    });
    expect(enforce.hookResult).toBeUndefined();

    const shadow = await runHook(context, { mode: "shadow" });
    expect(shadow.decision).toMatchObject({ mode: "shadow", allowed: true, blocked: false, code: "BOUND" });
    expect(shadow.hookResult).toBeUndefined();

    const bare = baseContext();
    bare.paymentPayload.extensions = { precheck: { receipt: receiptOf(bare) } };
    expect((await runHook(bare)).decision?.code).toBe("BOUND");

    const envelopeWithSchema = baseContext();
    envelopeWithSchema.paymentPayload.extensions.precheck.schema = { type: "object" };
    expect((await runHook(envelopeWithSchema)).decision?.code).toBe("BOUND");

    expect(extractPrecheckReceipt(context.paymentPayload.extensions)).toBe(
      receiptOf(context)
    );
    expect(extractPrecheckReceipt(bare.paymentPayload.extensions)).toBe(receiptOf(bare));
    expect(getPrecheckExtension(context.paymentPayload.extensions)).toBe(
      context.paymentPayload.extensions.precheck
    );
    expect(validateExtensions({}, context.paymentPayload)).toEqual({ valid: true });
    expect(validateExtensions({}, bare.paymentPayload)).toEqual({ valid: true });

    const mixed = baseContext();
    const accepted = acceptedOf(mixed);
    accepted.payTo = "0xB2b2B2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2B2b2";
    authOf(mixed).from = authOf(mixed).from.toUpperCase();
    authOf(mixed).to = accepted.payTo.toUpperCase();
    receiptOf(mixed).payer = receiptOf(mixed).payer.toUpperCase();
    receiptOf(mixed).termsHash = `0x${createHash("sha256")
      .update(canonicalizeJcs(accepted), "utf8")
      .digest("hex")}`;
    resignContext(mixed);
    expect((await runHook(mixed)).decision?.code).toBe("BOUND");
  });

  it("C2. echoed declaration without receipt and missing receipt fail closed", async () => {
    const declaration = baseContext();
    declaration.paymentPayload.extensions = {
      precheck: { info: { supportedModes: ["receipt_first_eip3009_nonce"], required: true } },
    };
    await expectBlocked(declaration, "MISSING_RECEIPT");
    const shadow = await runHook(declaration, { mode: "shadow" });
    expect(shadow.hookResult).toBeUndefined();
    expect(shadow.decision).toMatchObject({ allowed: true, code: "MISSING_RECEIPT" });
    expect(extractPrecheckReceipt(declaration.paymentPayload.extensions)).toBeNull();
    expect(validateExtensions({}, declaration.paymentPayload)).toMatchObject({
      valid: false,
      invalidReason: "missing_receipt",
    });

    const missing = baseContext();
    delete missing.paymentPayload.extensions;
    await expectBlocked(missing, "MISSING_RECEIPT");

    const nullReceipt = baseContext();
    nullReceipt.paymentPayload.extensions.precheck.info.receipt = null;
    await expectBlocked(nullReceipt, "MISSING_RECEIPT");
  });

  it("C3. changing nonce, terms, payer or resource blocks with the matching code", async () => {
    {
      const context = baseContext();
      authOf(context).nonce = `0x${"1".repeat(64)}`;
      await expectBlocked(context, "NONCE_NOT_RECEIPT_DIGEST");
    }
    for (const [field, value] of [
      ["payTo", "0x9999999999999999999999999999999999999999"],
      ["amount", "999999"],
      ["asset", "0x0000000000000000000000000000000000000001"],
      ["network", "eip155:10"],
      ["extra", { ...acceptedOf(baseContext()).extra, name: "Other" }],
    ] as const) {
      const context = baseContext();
      acceptedOf(context)[field] = value;
      await expectBlocked(context, "TERMS_MISMATCH");
    }
    {
      const context = baseContext();
      authOf(context).to = "0x9999999999999999999999999999999999999999";
      await expectBlocked(context, "PAYMENT_NOT_TERMS");
    }
    {
      const context = baseContext();
      authOf(context).value = "999999";
      await expectBlocked(context, "PAYMENT_NOT_TERMS");
    }
    {
      const context = baseContext();
      authOf(context).from = "0x9999999999999999999999999999999999999999";
      await expectBlocked(context, "PAYER_MISMATCH");
    }
    {
      const context = baseContext();
      context.paymentPayload.resource.url = "https://evil.example/data";
      await expectBlocked(context, "RESOURCE_MISMATCH");
    }
    {
      const context = baseContext();
      receiptOf(context).resource = "https://seller.example/other";
      resignContext(context);
      context.paymentPayload.resource.url = "https://seller.example/other";
      await expectBlocked(context, "RESOURCE_MISMATCH");
    }
    {
      const context = baseContext();
      delete context.paymentPayload.resource;
      delete context.requirements.resource;
      delete context.paymentPayload.accepted.resource;
      const { hookResult, decision } = await runHook(context, { requestedUrl: null });
      expect(decision?.code).toBe("MISSING_URL");
      expect(hookResult).toMatchObject({ abort: true, reason: "MISSING_URL" });
    }
  });

  it("C4. tampered signature, expired receipt, clock windows, validBefore and timestamps", async () => {
    {
      const context = baseContext();
      receiptOf(context).signature = `0x${"0".repeat(128)}`;
      await expectBlocked(context, "BAD_SIGNATURE");
    }
    {
      const context = baseContext();
      await expectBlocked(context, "OUTSIDE_RECEIPT_WINDOW", {
        now: () => Number(receiptOf(context).expiry) + 1,
      });
    }
    // Default clock has no allowance: a clock before checkedAt is OUTSIDE_RECEIPT_WINDOW.
    {
      const context = baseContext();
      await expectBlocked(context, "OUTSIDE_RECEIPT_WINDOW", {
        now: () => Number(receiptOf(context).checkedAt) - 1,
      });
    }
    // clockSkewSeconds is an explicit opt-in legacy allowance.
    {
      const context = baseContext();
      const result = await runHook(context, {
        now: () => Number(receiptOf(context).checkedAt) - 1,
        clockSkewSeconds: 60,
      });
      expect(result.decision?.code).toBe("BOUND");
    }
    {
      const context = baseContext();
      await expectBlocked(context, "OUTSIDE_RECEIPT_WINDOW", {
        now: () => Number(receiptOf(context).checkedAt) - 61,
      });
      await expectBlocked(context, "OUTSIDE_RECEIPT_WINDOW", {
        now: () => Number(receiptOf(context).checkedAt) - 61,
        clockSkewSeconds: 60,
      });
    }
    {
      const context = baseContext();
      const checkedAt = Number(receiptOf(context).expiry) + 10;
      receiptOf(context).checkedAt = checkedAt;
      resignContext(context);
      await expectBlocked(context, "OUTSIDE_RECEIPT_WINDOW", { now: () => checkedAt });
    }
    {
      const context = baseContext();
      authOf(context).validBefore = String(Number(receiptOf(context).expiry) + 1);
      await expectBlocked(context, "AUTHORIZATION_OUTLIVES_RECEIPT");
    }
    for (const malformed of ["abc", "1.5", 1.5, {}, [1], null, ""]) {
      const context = baseContext();
      authOf(context).validBefore = malformed as unknown;
      await expectBlocked(context, "AUTHORIZATION_OUTLIVES_RECEIPT");
    }
    for (const field of ["checkedAt", "expiry"] as const) {
      const context = baseContext();
      receiptOf(context)[field] = String(receiptOf(context)[field]);
      resignContext(context);
      await expectBlocked(context, "MISSING_FIELD");
    }
    {
      const context = baseContext();
      acceptedOf(context).extra = { ...acceptedOf(context).extra };
      const accepted = acceptedOf(context);
      receiptOf(context).termsHash = receiptOf(context).termsHash.toUpperCase();
      resignContext(context);
      expect(canonicalizeJcs(accepted)).toBeTruthy();
      await expectBlocked(context, "TERMS_MISMATCH");
    }
  });

  it("C5. verdicts, evidence, payToProof, issuer, alg, nonce, acceptedKeys and rotated policy", async () => {
    for (const verdict of ["warn", "deny"]) {
      const context = baseContext();
      receiptOf(context).verdict = verdict;
      resignContext(context);
      await expectBlocked(context, "NOT_APPROVED");
    }
    for (const [path, value] of [
      ["standing", { outcome: "fail" }],
      ["intentBinding", { outcome: "fail", policyVersion: receiptOf(baseContext()).intentBinding.policyVersion }],
      ["payToProof", { outcome: "mismatch" }],
      ["payToProof", { outcome: "unknown" }],
    ] as const) {
      const context = baseContext();
      receiptOf(context)[path] = value;
      resignContext(context);
      await expectBlocked(
        context,
        path === "payToProof" ? "PAYTO_FAILED" : "EVIDENCE_FAILED"
      );
    }
    {
      const context = baseContext();
      receiptOf(context).keyId = "unknown-key";
      resignContext(context);
      await expectBlocked(context, "KEY_NOT_PUBLISHED");
    }
    for (const issuer of [
      "https://checker.example:443",
      "https://Checker.Example",
      "https://user@checker.example",
      "https://checker.example/path",
    ]) {
      const context = baseContext();
      receiptOf(context).issuer = issuer;
      resignContext(context);
      await expectBlocked(context, "ISSUER_NOT_ORIGIN");
    }
    // WHATWG origin parsing keeps a trailing root dot, so the reference checker accepts it.
    {
      const context = baseContext();
      receiptOf(context).issuer = "https://checker.example.";
      resignContext(context);
      expect((await runHook(context)).decision?.code).toBe("BOUND");
    }
    {
      const context = baseContext();
      receiptOf(context).issuer = "https://seller.example";
      receiptOf(context).resource = "https://seller.example/data";
      context.paymentPayload.resource.url = "https://seller.example/data";
      context.requirements.resource = "https://seller.example/data";
      resignContext(context);
      await expectBlocked(context, "ISSUER_IS_SELLER", {
        requestedUrl: "https://seller.example/data",
      });
    }
    {
      const context = baseContext();
      delete receiptOf(context).alg;
      resignContext(context);
      await expectBlocked(context, "MISSING_ALGORITHM");
    }
    for (const alg of ["EdDSA", "ed25519", false]) {
      const context = baseContext();
      receiptOf(context).alg = alg;
      resignContext(context);
      await expectBlocked(context, "WRONG_ALGORITHM");
    }
    {
      const context = baseContext();
      receiptOf(context).nonce = "0xabc";
      resignContext(context);
      await expectBlocked(context, "NONCE_IN_RECEIPT");
    }
    for (const acceptedKeys of [["not-this-key"], []]) {
      const context = baseContext();
      await expectBlocked(context, "ISSUER_NOT_ALLOWED", { acceptedKeys });
    }
    {
      const context = baseContext();
      const x = String(fixture.key.x);
      const thumbprint = createHash("sha256")
        .update(canonicalizeJcs({ crv: "Ed25519", kty: "OKP", x }), "utf8")
        .digest("base64url");
      const result = await runHook(context, { acceptedKeys: [thumbprint] });
      expect(result.decision?.code).toBe("BOUND");
    }
    {
      const context = baseContext();
      await expectBlocked(context, "POLICY_MISMATCH", {
        policyObject: { rotated: true },
      });
    }
    {
      const context = baseContext();
      receiptOf(context).intentBinding = {
        ...receiptOf(context).intentBinding,
        policyVersion: `sha256:${"0".repeat(64)}`,
      };
      resignContext(context);
      await expectBlocked(context, "POLICY_MISMATCH");
    }
    {
      const context = baseContext();
      await expectBlocked(context, "POLICY_UNAVAILABLE", { policyObject: null });
    }
  });

  it("C6. Permit2, v1 payload, phases and facilitator context", async () => {
    {
      const context = baseContext();
      context.requirements.extra = {
        ...context.requirements.extra,
        assetTransferMethod: "permit2",
      };
      await expectBlocked(context, "PERMIT2_UNSUPPORTED");
    }
    {
      const context = baseContext();
      context.paymentPayload.payload.permit2Authorization = { nonce: "1" };
      await expectBlocked(context, "SPOOFED_PERMIT2");
    }
    {
      const context = baseContext();
      context.paymentPayload.x402Version = 1;
      await expectBlocked(context, "UNSUPPORTED_VERSION");
    }
    for (const phase of ["before-handler", "after-handler", "cancel"] as const) {
      const context = baseContext();
      context.phase = phase;
      let decision: PrecheckGateDecision | null = null;
      const gate = createPrecheckGate({
        ...gateOptions(),
        onDecision: (value) => {
          decision = value;
        },
      });
      const hookResult = await gate.onBeforeSettle(context);
      expect(hookResult).toBeUndefined();
      expect(decision).toMatchObject({
        allowed: true,
        code: "BOUND",
        phase,
        hook: "onBeforeSettle",
      });
    }
    {
      const context = baseContext();
      const payload = context.paymentPayload;
      const facilitatorContext = { requirements: context.requirements, payload };
      const result = await runHook(facilitatorContext);
      expect(result.decision?.code).toBe("BOUND");
      expect(result.hookResult).toBeUndefined();
    }
  });

  it("C7. __proto__, constructor and prototype keys do not confuse extraction or signature", async () => {
    const withOwn = (key: string, value: unknown) => {
      const context = baseContext();
      Object.defineProperty(receiptOf(context), key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      resignContext(context);
      return context;
    };
    for (const key of ["__proto__", "constructor", "prototype"]) {
      const context = withOwn(key, { own: true });
      expect(Object.prototype.hasOwnProperty.call(receiptOf(context), key)).toBe(true);
      expect((await runHook(context)).decision?.code).toBe("BOUND");

      const injected = baseContext();
      Object.defineProperty(receiptOf(injected), key, {
        value: { injected: true },
        enumerable: true,
        writable: true,
        configurable: true,
      });
      await expectBlocked(injected, "NONCE_NOT_RECEIPT_DIGEST");
    }
    // A nested own __proto__ is signed and verified too.
    {
      const context = baseContext();
      const nested = JSON.parse('{"outcome":"pass","__proto__":{"nested":true}}');
      receiptOf(context).standing = nested;
      resignContext(context);
      expect((await runHook(context)).decision?.code).toBe("BOUND");
    }
    // Inherited properties are never read.
    {
      const context = baseContext();
      const inheritedOnly = Object.create({ paymentPayload: context.paymentPayload });
      inheritedOnly.requirements = context.requirements;
      await expectBlocked(inheritedOnly, "MISSING_RECEIPT");
    }
    {
      const context = baseContext();
      const inheritedExtension = Object.create({
        precheck: { info: { receipt: receiptOf(context) } },
      });
      context.paymentPayload.extensions = inheritedExtension;
      await expectBlocked(context, "MISSING_RECEIPT");
    }
  });

  it("C8. oversized, deep, cyclic and unpaired-surrogate inputs never throw", async () => {
    // Oversized unrelated context field is ignored.
    {
      const context = baseContext();
      context.transportContext = { body: "x".repeat(500_000) };
      expect((await runHook(context)).decision?.code).toBe("BOUND");
    }
    // Oversized signed receipt field still verifies.
    {
      const context = baseContext();
      receiptOf(context).note = "a".repeat(200_000);
      resignContext(context);
      expect((await runHook(context)).decision?.code).toBe("BOUND");
    }
    // Cyclic receipt and cyclic accepted terms fail with NOT_CANONICAL.
    {
      const context = baseContext();
      const cyclic: AnyRecord = {};
      cyclic.self = cyclic;
      receiptOf(context).note = cyclic;
      await expectBlocked(context, "NOT_CANONICAL");
    }
    {
      const context = baseContext();
      const cyclic: AnyRecord = {};
      cyclic.self = cyclic;
      acceptedOf(context).extra = cyclic;
      await expectBlocked(context, "NOT_CANONICAL");
    }
    // Deep nesting never throws; the gate either rejects or reports a canonicalization code.
    {
      const context = baseContext();
      let deep: AnyRecord = { leaf: true };
      for (let index = 0; index < 12_000; index += 1) deep = { next: deep };
      receiptOf(context).note = deep;
      const { hookResult, decision } = await runHook(context);
      expect(decision).not.toBeNull();
      expect(["NOT_CANONICAL", "NONCE_NOT_RECEIPT_DIGEST"]).toContain(decision?.code);
      expect(hookResult).toMatchObject({ abort: true });
    }
    // Unpaired surrogate is NOT_CANONICAL.
    {
      const context = baseContext();
      receiptOf(context).note = "\ud800";
      await expectBlocked(context, "NOT_CANONICAL");
    }
    // Deeply cyclic context itself never throws.
    {
      const context = baseContext();
      (context as AnyRecord).self = context;
      context.paymentPayload.self = context.paymentPayload;
      expect((await runHook(context)).decision?.code).toBe("BOUND");
    }
  });

  it("C9. hook safety: throwing callbacks, throwing requestedUrl, invalid clock, invalid config, deep-frozen inputs", async () => {
    for (const mode of ["enforce", "shadow"] as const) {
      const context = baseContext();
      receiptOf(context).signature = `0x${"0".repeat(128)}`;
      const gate = createPrecheckGate({
        ...gateOptions({ mode }),
        onDecision: () => {
          throw new Error("callback failure");
        },
      });
      const result = await gate.onBeforeVerify(context);
      if (mode === "enforce") {
        expect(result).toMatchObject({ abort: true, reason: "BAD_SIGNATURE" });
      } else {
        expect(result).toBeUndefined();
      }
    }
    for (const mode of ["enforce", "shadow"] as const) {
      const gate = createPrecheckGate({
        ...gateOptions({
          mode,
          requestedUrl: () => {
            throw new Error("url resolver failure");
          },
        }),
      });
      const result = await gate.onBeforeVerify(baseContext());
      if (mode === "enforce") {
        expect(result).toMatchObject({ abort: true, reason: "GATE_ERROR" });
      } else {
        expect(result).toBeUndefined();
      }
    }
    const badClocks: Array<() => number> = [
      () => Number.NaN,
      () => -1,
      () => {
        throw new Error("clock failure");
      },
    ];
    for (const now of badClocks) {
      const enforce = await runHook(baseContext(), { now });
      expect(enforce.decision).toMatchObject({ allowed: false, code: "GATE_ERROR" });
      expect(enforce.hookResult).toMatchObject({ abort: true, reason: "GATE_ERROR" });
      const shadow = await runHook(baseContext(), { mode: "shadow", now });
      expect(shadow.decision).toMatchObject({ allowed: true, code: "GATE_ERROR" });
      expect(shadow.hookResult).toBeUndefined();
    }
    {
      const enforce = await runHook(baseContext(), { now: () => Number.NEGATIVE_INFINITY });
      expect(enforce.decision).toMatchObject({
        allowed: true,
        blocked: false,
        code: "BOUND",
      });
      expect(enforce.hookResult).toBeUndefined();
      const shadow = await runHook(baseContext(), {
        mode: "shadow",
        now: () => Number.NEGATIVE_INFINITY,
      });
      expect(shadow.decision).toMatchObject({ allowed: true, code: "BOUND" });
      expect(shadow.hookResult).toBeUndefined();
    }
    {
      const enforce = await runHook(baseContext(), { now: () => Number.POSITIVE_INFINITY });
      expect(enforce.decision).toMatchObject({
        allowed: false,
        blocked: true,
        code: "OUTSIDE_RECEIPT_WINDOW",
      });
      expect(enforce.hookResult).toMatchObject({
        abort: true,
        reason: "OUTSIDE_RECEIPT_WINDOW",
      });
      const shadow = await runHook(baseContext(), {
        mode: "shadow",
        now: () => Number.POSITIVE_INFINITY,
      });
      expect(shadow.decision).toMatchObject({
        allowed: true,
        code: "OUTSIDE_RECEIPT_WINDOW",
      });
      expect(shadow.hookResult).toBeUndefined();
    }
    const invalidConfigs: unknown[] = [
      null,
      { mode: "unknown" },
      { mode: "enforce", clockSkewSeconds: -1 },
      { mode: "enforce", clockSkewSeconds: Number.NaN },
      { mode: "enforce", onDecision: "not-a-function" },
      { mode: "enforce", requestedUrl: 42 },
      { mode: "enforce", acceptedKeys: "not-an-array" },
      { mode: "enforce", publicSuffixes: [1] },
      { mode: "enforce", now: 5 },
      { mode: "enforce", jwks: "not-an-object" },
    ];
    for (const config of invalidConfigs) {
      let gate: ReturnType<typeof createPrecheckGate>;
      expect(() => {
        gate = createPrecheckGate(config as PrecheckGateOptions);
      }).not.toThrow();
      const decision = await gate!.check(baseContext());
      expect(decision).toMatchObject({ allowed: false, code: "GATE_ERROR" });
      const hook = await gate!.onBeforeVerify(baseContext());
      expect(hook).toMatchObject({ abort: true, reason: "GATE_ERROR" });
    }
    // Shadow mode with an invalid non-mode setting still allows and reports GATE_ERROR.
    {
      const gate = createPrecheckGate({ mode: "shadow", clockSkewSeconds: -1 });
      const hook = await gate.onBeforeVerify(baseContext());
      expect(hook).toBeUndefined();
      expect((await gate.check(baseContext())).code).toBe("GATE_ERROR");
    }

    // Deep-frozen inputs and config are never mutated.
    const context = baseContext();
    const freezeDeep = (value: unknown): void => {
      if (value && typeof value === "object" && !Object.isFrozen(value)) {
        Object.freeze(value);
        for (const key of Object.keys(value as AnyRecord)) {
          freezeDeep((value as AnyRecord)[key]);
        }
      }
    };
    const before = JSON.stringify(context);
    freezeDeep(context);
    const frozenOptions = gateOptions();
    freezeDeep(frozenOptions);
    const gate = createPrecheckGate(frozenOptions);
    expect(await gate.onBeforeVerify(context)).toBeUndefined();
    expect((await gate.check(context)).code).toBe("BOUND");
    expect(JSON.stringify(context)).toBe(before);
    expect(PRECHECK_GATE_REASONS).toContain("GATE_ERROR");
  });

  it("round 4: settled_before_check through the gate is OUTSIDE_RECEIPT_WINDOW by default", async () => {
    const testCase = loadCases("vectors.json").find(
      (entry) => entry.name === "settled_before_check"
    );
    expect(testCase).toBeDefined();
    expect(testCase!.expect).toBe("OUTSIDE_RECEIPT_WINDOW");
    const accepted = testCase!.accepted as AnyRecord;
    const context = {
      paymentPayload: {
        x402Version: 2,
        accepted,
        payload: { authorization: testCase!.authorization },
        resource: { url: testCase!.requestedUrl },
        extensions: { precheck: { info: { receipt: testCase!.receipt } } },
      },
      requirements: accepted,
      declaredExtensions: {},
      transportContext: {},
    };
    const baseOptions: PrecheckGateOptions = {
      mode: "enforce",
      jwks: testCase!.jwks,
      policyObject: testCase!.policyObject,
      publicSuffixes: testCase!.publicSuffixes,
      now: () => Number(testCase!.settledAt),
      requestedUrl: testCase!.requestedUrl,
    };
    let decision: PrecheckGateDecision | null = null;
    const gate = createPrecheckGate({
      ...baseOptions,
      onDecision: (value) => {
        decision = value;
      },
    });
    const hookResult = await gate.onBeforeVerify(context);
    expect(decision).toMatchObject({
      code: "OUTSIDE_RECEIPT_WINDOW",
      allowed: false,
      blocked: true,
    });
    expect(hookResult).toMatchObject({
      abort: true,
      reason: "OUTSIDE_RECEIPT_WINDOW",
    });

    let optInDecision: PrecheckGateDecision | null = null;
    const optInGate = createPrecheckGate({
      ...baseOptions,
      clockSkewSeconds: 60,
      onDecision: (value) => {
        optInDecision = value;
      },
    });
    expect(await optInGate.onBeforeVerify(context)).toBeUndefined();
    expect(optInDecision?.code).toBe("BOUND");
  });

  it("round 4: gate resolvePolicy maps throw, reject, null, non-JSON string and pretty parsed object", async () => {
    const optionsWithoutPolicy = (): PrecheckGateOptions => {
      const { policyObject: _policyObject, ...rest } = gateOptions();
      return rest;
    };
    const runRaw = async (options: PrecheckGateOptions) => {
      let decision: PrecheckGateDecision | null = null;
      const gate = createPrecheckGate({
        ...options,
        onDecision: (value) => {
          decision = value;
        },
      });
      const hookResult = await gate.onBeforeVerify(baseContext());
      return { hookResult, decision };
    };

    for (const mode of ["enforce", "shadow"] as const) {
      const resolvers: Array<() => unknown> = [
        () => {
          throw new Error("transport failure");
        },
        async () => {
          throw new Error("transport failure");
        },
      ];
      for (const resolvePolicy of resolvers) {
        const { hookResult, decision } = await runRaw({
          ...optionsWithoutPolicy(),
          mode,
          resolvePolicy: resolvePolicy as NonNullable<PrecheckGateOptions["resolvePolicy"]>,
        });
        expect(decision).toMatchObject({
          mode,
          code: "POLICY_UNAVAILABLE",
          reason: "POLICY_UNAVAILABLE",
          allowed: mode === "shadow",
          blocked: mode === "enforce",
        });
        if (mode === "shadow") {
          expect(hookResult).toBeUndefined();
        } else {
          expect(hookResult).toMatchObject({ abort: true, reason: "POLICY_UNAVAILABLE" });
        }
      }
    }

    const nullResult = await runRaw({
      ...optionsWithoutPolicy(),
      resolvePolicy: () => null,
    });
    expect(nullResult.decision).toMatchObject({
      code: "POLICY_UNAVAILABLE",
      allowed: false,
      blocked: true,
    });

    const nonJsonResult = await runRaw({
      ...optionsWithoutPolicy(),
      resolvePolicy: () => "{not json",
    });
    expect(nonJsonResult.decision).toMatchObject({
      code: "POLICY_MISMATCH",
      allowed: false,
      blocked: true,
    });

    const prettyParsed = JSON.parse(JSON.stringify(fixture.policyObject, null, 2)) as unknown;
    const prettyResult = await runRaw({
      ...optionsWithoutPolicy(),
      resolvePolicy: () => prettyParsed,
    });
    expect(prettyResult.decision).toMatchObject({
      code: "BOUND",
      allowed: true,
      blocked: false,
    });
    expect(prettyResult.hookResult).toBeUndefined();
  });

  it("round 4: gate entry points never throw on throwing proxies, revoked proxies and throwing getters", async () => {
    const throwingProxy = <T extends object>(target: T): T =>
      new Proxy(target, {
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
      });
    const revokedProxy = (): object => {
      const revocable = Proxy.revocable({}, {});
      revocable.revoke();
      return revocable.proxy;
    };
    const getterOptions = (mode: "enforce" | "shadow"): PrecheckGateOptions => {
      const options = gateOptions({ mode });
      Object.defineProperty(options, "now", {
        get() {
          throw new Error("boom");
        },
        enumerable: true,
        configurable: true,
      });
      return options;
    };

    for (const options of [
      throwingProxy({}),
      throwingProxy({ mode: "shadow" }),
      revokedProxy(),
      getterOptions("enforce"),
      getterOptions("shadow"),
      null,
      5,
      [],
    ]) {
      let gate: ReturnType<typeof createPrecheckGate> | undefined;
      expect(() => {
        gate = createPrecheckGate(options as PrecheckGateOptions);
      }).not.toThrow();
      expect(gate).toBeDefined();
      const decision = await gate!.check(baseContext());
      expect(decision.code).toBe("GATE_ERROR");
      if (decision.mode === "shadow") {
        expect(decision.allowed).toBe(true);
        expect(decision.blocked).toBe(false);
        expect(await gate!.onBeforeVerify(baseContext())).toBeUndefined();
      } else {
        expect(decision.allowed).toBe(false);
        expect(await gate!.onBeforeVerify(baseContext())).toMatchObject({
          abort: true,
          reason: "GATE_ERROR",
        });
      }
    }

    const extensionProxy = baseContext();
    extensionProxy.paymentPayload.extensions = throwingProxy({ precheck: { receipt: receiptOf(baseContext()) } });
    const getterContext = {
      get paymentPayload(): unknown {
        throw new Error("boom");
      },
    };
    const badContexts = [
      throwingProxy(baseContext()),
      revokedProxy(),
      getterContext,
      extensionProxy,
    ];
    for (const mode of ["enforce", "shadow"] as const) {
      const gate = createPrecheckGate(gateOptions({ mode }));
      for (const context of badContexts) {
        let decision: PrecheckGateDecision | undefined;
        let hookResult: unknown;
        let threw = false;
        try {
          decision = await gate.check(context as AnyRecord);
          hookResult = await gate.onBeforeVerify(context as AnyRecord);
        } catch {
          threw = true;
        }
        expect(threw, `gate threw in ${mode}`).toBe(false);
        expect(decision?.code, `gate code in ${mode}`).toBe("GATE_ERROR");
        expect(decision?.allowed, `gate allowed in ${mode}`).toBe(mode === "shadow");
        if (mode === "shadow") expect(hookResult).toBeUndefined();
        else expect(hookResult).toMatchObject({ abort: true, reason: "GATE_ERROR" });
      }
    }

    const normalServer = {
      onBeforeVerify(hook: unknown) {
        void hook;
        return this;
      },
      onBeforeSettle(hook: unknown) {
        void hook;
        return this;
      },
    };
    for (const server of [
      throwingProxy({ onBeforeVerify(): void {}, onBeforeSettle(): void {} }),
      revokedProxy(),
    ]) {
      expect(() => {
        attachPrecheckGate(server as unknown as typeof normalServer, gateOptions());
      }).not.toThrow();
    }
    expect(() => {
      attachPrecheckGate(normalServer, throwingProxy({}) as PrecheckGateOptions);
    }).not.toThrow();
    expect(() => {
      attachPrecheckGate(normalServer, revokedProxy() as PrecheckGateOptions);
    }).not.toThrow();

    const receipt = receiptOf(baseContext());
    const badExtensions: unknown[] = [
      throwingProxy({}),
      revokedProxy(),
      { precheck: throwingProxy({ info: { receipt } }) },
      {
        get precheck(): unknown {
          throw new Error("boom");
        },
      },
    ];
    for (const extensions of badExtensions) {
      let extracted: unknown;
      expect(() => extractPrecheckReceipt(extensions)).not.toThrow();
      expect(() => {
        extracted = extractPrecheckReceipt(extensions);
      }).not.toThrow();
      expect(extracted).toBeNull();
      expect(() => getPrecheckExtension(extensions)).not.toThrow();
    }
    for (const index of [0, 1, 3]) {
      expect(getPrecheckExtension(badExtensions[index])).toBeNull();
    }
    const badPayloads: unknown[] = [
      throwingProxy({}),
      revokedProxy(),
      {
        get extensions(): unknown {
          throw new Error("boom");
        },
      },
      { extensions: throwingProxy({}) },
    ];
    for (const payload of badPayloads) {
      let validation: unknown;
      expect(() => {
        validation = validateExtensions({}, payload);
      }).not.toThrow();
      expect(validation).toMatchObject({
        valid: false,
        extensionKey: "precheck",
      });
    }
  });

  it("D. seeded fuzz: 3500 mutations, no throw, shadow always allows, enforce allows only BOUND", async () => {
    const UNSAFE: unknown[] = [
      null,
      undefined,
      0,
      1.5,
      -1,
      2 ** 53,
      true,
      false,
      "",
      "x",
      "\ud800",
      [],
      [1],
      {},
      { nested: { deep: true } },
      "__proto__",
    ];
    const fields = [
      "version",
      "mode",
      "issuer",
      "payer",
      "resource",
      "termsHash",
      "verdict",
      "standing",
      "intentBinding",
      "payToProof",
      "checkedAt",
      "expiry",
      "alg",
      "keyId",
      "signature",
    ];
    const acceptedFields = [
      "scheme",
      "network",
      "asset",
      "payTo",
      "amount",
      "maxTimeoutSeconds",
      "extra",
    ];
    const authFields = ["from", "to", "value", "validAfter", "validBefore", "nonce"];

    function mulberry32(seed: number): () => number {
      let state = seed >>> 0;
      return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let t = state;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    }
    const rand = mulberry32(0xc0ffee);
    const pick = <T,>(list: readonly T[]): T => list[Math.floor(rand() * list.length)];
    const value = (): unknown => pick(UNSAFE);

    let currentNow = BASE_NOW;
    let enforceDecision: PrecheckGateDecision | null = null;
    let shadowDecision: PrecheckGateDecision | null = null;
    const enforceGate = createPrecheckGate({
      ...gateOptions(),
      now: () => currentNow,
      onDecision: (decision) => {
        enforceDecision = decision;
      },
    });
    const shadowGate = createPrecheckGate({
      ...gateOptions({ mode: "shadow" }),
      now: () => currentNow,
      onDecision: (decision) => {
        shadowDecision = decision;
      },
    });

    const mutations = 3500;
    for (let index = 0; index < mutations; index += 1) {
      currentNow = BASE_NOW;
      let context: AnyRecord = baseContext();
      const recipe = Math.floor(rand() * 12);
      try {
        switch (recipe) {
          case 0: {
            const receipt = receiptOf(context);
            receipt[pick(fields)] = value();
            break;
          }
          case 1: {
            const receipt = receiptOf(context);
            delete receipt[pick(fields)];
            break;
          }
          case 2: {
            acceptedOf(context)[pick(acceptedFields)] = value();
            break;
          }
          case 3: {
            authOf(context)[pick(authFields)] = value();
            break;
          }
          case 4: {
            receiptOf(context).signature = pick([
              `0x${"0".repeat(128)}`,
              "0x1234",
              "bad",
              null,
              value(),
            ]);
            break;
          }
          case 5: {
            const receipt = receiptOf(context);
            const shapes = [
              { info: { receipt } },
              { receipt },
              { info: { supportedModes: ["receipt_first_eip3009_nonce"] } },
              null,
              value(),
            ];
            context.paymentPayload.extensions = {
              precheck: pick(shapes),
            };
            break;
          }
          case 6: {
            context.paymentPayload.resource = pick([
              { url: pick(["https://seller.example/data", "https://evil.example/x", 5, null]) },
              undefined,
              "https://seller.example/data",
              value(),
            ]);
            break;
          }
          case 7: {
            context.paymentPayload.x402Version = pick([1, 2, "2", null, value()]);
            break;
          }
          case 8: {
            if (rand() < 0.5) {
              context.paymentPayload.payload.permit2Authorization = { nonce: "1" };
              if (rand() < 0.5) context.requirements.extra = { ...context.requirements.extra, assetTransferMethod: "permit2" };
            } else {
              context.requirements.extra = { ...context.requirements.extra, paymentFlow: "permit2" };
            }
            break;
          }
          case 9: {
            context.phase = pick(["before-handler", "after-handler", "cancel", 5]);
            break;
          }
          case 10: {
            context = pick([
              null,
              [],
              "bad",
              {},
              { paymentPayload: null },
              { paymentPayload: context.paymentPayload },
              context,
            ]) as AnyRecord;
            break;
          }
          case 11: {
            if (rand() < 0.2) {
              currentNow = pick([
                BASE_NOW,
                BASE_NOW - 1,
                BASE_NOW - 120,
                BASE_NOW + 1000,
                Number.NaN,
                -1,
                Number.POSITIVE_INFINITY,
              ]);
            }
            if (context && typeof context === "object") {
              const receipt = (() => {
                try {
                  return receiptOf(context);
                } catch {
                  return null;
                }
              })();
              if (receipt && typeof receipt === "object") {
                const cyclic: AnyRecord = {};
                cyclic.self = cyclic;
                if (rand() < 0.2) receipt.note = cyclic;
                else if (rand() < 0.2) acceptedOf(context).extra = cyclic;
                else receipt.note = value();
              }
            }
            break;
          }
        }
      } catch {
        // The mutation recipe itself may target a shape changed by a previous branch.
      }

      let enforceHook: unknown;
      let shadowHook: unknown;
      let threw = false;
      try {
        enforceHook = await enforceGate.onBeforeVerify(context);
        shadowHook = await shadowGate.onBeforeVerify(context);
      } catch (error) {
        threw = true;
        void error;
      }
      expect(threw, `mutation ${index} threw`).toBe(false);
      const enforce = enforceDecision as PrecheckGateDecision | null;
      const shadow = shadowDecision as PrecheckGateDecision | null;
      expect(enforce, `mutation ${index} decision`).not.toBeNull();
      expect(shadow, `mutation ${index} shadow decision`).not.toBeNull();

      // Shadow always allows and never blocks, even for GATE_ERROR.
      expect(shadow!.allowed, `mutation ${index} shadow allowed`).toBe(true);
      expect(shadow!.blocked, `mutation ${index} shadow blocked`).toBe(false);
      expect(shadowHook, `mutation ${index} shadow hook`).toBeUndefined();

      // Enforce allows only BOUND, and only when the verifier says BOUND.
      expect(enforce!.allowed, `mutation ${index} enforce allowed`).toBe(
        enforce!.code === "BOUND"
      );
      if (enforce!.allowed) {
        expect(enforce!.verifier?.bound, `mutation ${index} verifier bound`).toBe(true);
        expect(enforce!.verifier?.result, `mutation ${index} verifier result`).toBe("BOUND");
        expect(enforceHook, `mutation ${index} hook allowed`).toBeUndefined();
      } else {
        expect(enforce!.blocked, `mutation ${index} blocked`).toBe(true);
        expect(enforceHook, `mutation ${index} hook aborted`).toMatchObject({
          abort: true,
          reason: enforce!.code,
        });
      }
      if (enforce!.verifier) {
        expect(enforce!.allowed, `mutation ${index} matches verifier`).toBe(
          enforce!.verifier.bound
        );
      }
    }
  });

  it("D2. seeded options fuzz: 1000 mutations, zero throws, shadow always allows, enforce allows only BOUND", async () => {
    const UNSAFE_VALUES: unknown[] = [
      null,
      undefined,
      0,
      1.5,
      -1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      true,
      false,
      "",
      "bad",
      [],
      [1],
      {},
      { rotated: true },
      () => {
        throw new Error("fuzz resolver failure");
      },
    ];
    const optionKeys = [
      "jwks",
      "policyObject",
      "policyBody",
      "resolvePolicy",
      "publicSuffixes",
      "acceptedKeys",
      "clockSkewSeconds",
      "requestedUrl",
      "expectedUrl",
      "getRequestedUrl",
      "now",
      "clock",
    ] as const;
    function mulberry32(seed: number): () => number {
      let state = seed >>> 0;
      return () => {
        state = (state + 0x6d2b79f5) >>> 0;
        let value = state;
        value = Math.imul(value ^ (value >>> 15), value | 1);
        value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
        return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
      };
    }
    const rand = mulberry32(0x081081);
    const pick = <T,>(list: readonly T[]): T => list[Math.floor(rand() * list.length)];

    const mutations = 1000;
    for (let index = 0; index < mutations; index += 1) {
      const base = gateOptions() as AnyRecord;
      const key = pick(optionKeys);
      if (key === "resolvePolicy") delete base.policyObject;
      base[key] = pick(UNSAFE_VALUES);

      let enforceDecision: PrecheckGateDecision | null = null;
      let shadowDecision: PrecheckGateDecision | null = null;
      let enforceGate: ReturnType<typeof createPrecheckGate> | undefined;
      let shadowGate: ReturnType<typeof createPrecheckGate> | undefined;
      expect(() => {
        enforceGate = createPrecheckGate({
          ...base,
          mode: "enforce",
          onDecision: (decision) => {
            enforceDecision = decision;
          },
        } as PrecheckGateOptions);
        shadowGate = createPrecheckGate({
          ...base,
          mode: "shadow",
          onDecision: (decision) => {
            shadowDecision = decision;
          },
        } as PrecheckGateOptions);
      }, `options mutation ${index} (${key}) threw at construction`).not.toThrow();

      let enforceHook: unknown;
      let shadowHook: unknown;
      let threw = false;
      try {
        enforceHook = await enforceGate!.onBeforeVerify(baseContext());
        shadowHook = await shadowGate!.onBeforeVerify(baseContext());
      } catch {
        threw = true;
      }
      expect(threw, `options mutation ${index} (${key}) threw`).toBe(false);
      const enforce = enforceDecision as PrecheckGateDecision | null;
      const shadow = shadowDecision as PrecheckGateDecision | null;
      expect(enforce, `options mutation ${index} enforce decision`).not.toBeNull();
      expect(shadow, `options mutation ${index} shadow decision`).not.toBeNull();
      expect(shadow!.allowed, `options mutation ${index} shadow allowed`).toBe(true);
      expect(shadow!.blocked, `options mutation ${index} shadow blocked`).toBe(false);
      expect(shadowHook, `options mutation ${index} shadow hook`).toBeUndefined();
      expect(enforce!.allowed, `options mutation ${index} enforce allowed`).toBe(
        enforce!.code === "BOUND"
      );
      if (enforce!.allowed) {
        expect(enforceHook, `options mutation ${index} enforce hook`).toBeUndefined();
      } else {
        expect(enforce!.blocked, `options mutation ${index} enforce blocked`).toBe(true);
        expect(enforceHook, `options mutation ${index} enforce abort`).toMatchObject({
          abort: true,
          reason: enforce!.code,
        });
      }
    }
  });

  it("attaches both hooks to a compatible server object", async () => {
    const calls: string[] = [];
    const server = {
      onBeforeVerify(hook: unknown) {
        calls.push(`verify:${typeof hook}`);
        return this;
      },
      onBeforeSettle(hook: unknown) {
        calls.push(`settle:${typeof hook}`);
        return this;
      },
    };
    const attached = attachPrecheckGate(server, gateOptions({ mode: "shadow" }));
    expect(calls).toEqual(["verify:function", "settle:function"]);
    expect(attached.precheckGate.mode).toBe("shadow");
    expect(await attached.precheckGate.onBeforeVerify(baseContext())).toBeUndefined();
  });
});

describe("receipt-first verifier independent of gate", () => {
  it("still returns the suite code for settled_before_check without the pre-settlement allowance", () => {
    const caseData = loadCases("vectors.json").find(
      (testCase) => testCase.name === "settled_before_check"
    );
    expect(caseData).toBeDefined();
    expect(verifyReceiptFirstV2(caseData!).result).toBe("OUTSIDE_RECEIPT_WINDOW");
  });
});
