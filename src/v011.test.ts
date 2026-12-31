import { generateKeyPairSync, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  CLEARANCE_BASE_SEPOLIA_USDC,
  CLEARANCE_TESTNET_NETWORK,
  HIRE_BUILDER_CODE_DATA_SUFFIX,
  appendBuilderCode,
  buildReceiptAnchorProof,
  canonicalJson,
  checkBuyerAuthorizationValidBefore,
  checkClearingCompatibility,
  checkPayToDns,
  checkClearanceReceiptBinding,
  clearanceReceiptFieldReasons,
  computeReceiptAnchorLeaf,
  computeReceiptAnchorRoot,
  countBuilderCodeSuffix,
  evaluateCallPlan,
  evaluatePayToRecords,
  filterPredictionPermits,
  filterTokenizedStocksRecords,
  filterVaultDepositFlows,
  hasLaunchpadB20Fields,
  hasTokenizedStockFields,
  holderEligibilityAllows,
  isAllowedClearanceTtl,
  isValidDnsDomain,
  listClearanceReceiptsByWallet,
  normalizePayToRecordForDependency,
  parseX402PayToTxtRecord,
  registerAgentBuilderCode,
  verifyClearanceReceipt,
  verifyReceiptAnchorProof,
} from "./index.js";
import { HIRE_BUILDER_CODE, createViemPermitSigner, type SignContext } from "./index.js";

const SELLER = `0x${"b2".repeat(20)}`;
const THIEF = `0x${"d4".repeat(20)}`;
const ISSUANCE_ID = `v8iss_${"a".repeat(32)}`;
const DIGEST = `0x${"c".repeat(64)}`;

describe("0.11.0 buyer validBefore check", () => {
  it("allows equal and below, refuses one above, and treats malformed as missing", () => {
    expect(checkBuyerAuthorizationValidBefore({ validBefore: 100, expiry: 100 })).toMatchObject({ decision: "allow", allow: true, reasons: [] });
    expect(checkBuyerAuthorizationValidBefore({ validBefore: 99, expiry: 100 })).toMatchObject({ allow: true });
    expect(checkBuyerAuthorizationValidBefore({ validBefore: 101, expiry: 100 })).toMatchObject({
      decision: "refuse",
      allow: false,
      reasons: ["AUTHORIZATION_OUTLIVES_RECEIPT"],
    });
    for (const bad of [null, {}, { validBefore: 1.5, expiry: 2 }, { validBefore: "01", expiry: "2" }, { validBefore: -1, expiry: 2 }, { validBefore: true, expiry: 2 }]) {
      expect(checkBuyerAuthorizationValidBefore(bad as never)).toMatchObject({
        decision: "refuse",
        reasons: ["MISSING_FIELD"],
      });
    }
  });
});

describe("0.11.0 payto= DNS alias", () => {
  it("accepts a=, payto=, both equal, and rejects both different and repeated keys", () => {
    expect(parseX402PayToTxtRecord(`v=x402payto1; a=${SELLER}`)).toMatchObject({ ok: true, outcome: "verified", source: "a" });
    expect(parseX402PayToTxtRecord(`v=x402payto1; payto=${SELLER}`)).toMatchObject({ ok: true, source: "payto", addresses: [SELLER.toLowerCase()] });
    expect(parseX402PayToTxtRecord(`v=x402payto1; a=${SELLER}; payto=${SELLER.toLowerCase()}`)).toMatchObject({ ok: true, source: "both" });
    expect(parseX402PayToTxtRecord(`v=x402payto1; a=${SELLER}; payto=${THIEF}`)).toMatchObject({ ok: false, reason: "a_payto_mismatch" });
    expect(parseX402PayToTxtRecord(`v=x402payto1; a=${SELLER}; a=${SELLER}`)).toMatchObject({ ok: false, reason: "repeated_key_a" });
    expect(parseX402PayToTxtRecord(`v=x402payto1; payto=${SELLER}; payto=${SELLER}`)).toMatchObject({ ok: false, reason: "repeated_key_payto" });
    expect(parseX402PayToTxtRecord(`v=x402payto1; payto=nonsense`)).toMatchObject({ ok: false, reason: "bad_payto_address" });
    expect(parseX402PayToTxtRecord("payto=x")).toMatchObject({ ok: false, reason: "unsupported_version" });
    expect(parseX402PayToTxtRecord("v=x402payto1; badpair")).toMatchObject({ ok: false, reason: "bad_pair" });
  });

  it("evaluates records and normalizes for the a=-only dependency parser", () => {
    expect(evaluatePayToRecords(SELLER, [`v=x402payto1; payto=${SELLER}`])).toMatchObject({ ok: true, outcome: "verified" });
    expect(evaluatePayToRecords(SELLER, [`v=x402payto1; payto=${THIEF}`])).toMatchObject({ ok: true, outcome: "mismatch" });
    expect(evaluatePayToRecords(SELLER, [])).toMatchObject({ ok: true, outcome: "absent" });
    expect(normalizePayToRecordForDependency(`v=x402payto1; payto=${SELLER}`)).toBe(`v=x402payto1; a=${SELLER}`);
    expect(normalizePayToRecordForDependency(`v=x402payto1; a=${SELLER}; payto=${SELLER}`)).toBe(`v=x402payto1; a=${SELLER}`);
    expect(normalizePayToRecordForDependency(`v=x402payto1; a=${SELLER}; payto=${THIEF}`)).toBe(`v=x402payto1; a=${SELLER}; a=${THIEF}`);
  });

  it("checks DNS with a set DoH URL and rejects bad domains", async () => {
    expect(isValidDnsDomain("seller.example")).toBe(true);
    expect(isValidDnsDomain("bad domain")).toBe(false);
    expect(isValidDnsDomain("../evil.example")).toBe(false);
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      expect(String(input)).toContain("https://cloudflare-dns.com/dns-query?name=_x402-payto.seller.example&type=TXT");
      return Response.json({ Answer: [{ type: 16, data: `"v=x402payto1; payto=${SELLER}"` }] });
    });
    const result = await checkPayToDns({ domain: "seller.example", address: SELLER, fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(result).toMatchObject({ ok: true, outcome: "verified", recordName: "_x402-payto.seller.example" });
    expect(await checkPayToDns({ domain: "bad domain", address: SELLER, fetchImpl })).toMatchObject({ ok: false, reason: "bad_domain" });
  });
});

describe("0.11.0 plan guard", () => {
  it("requires the suffix exactly once and reports nested calls and unlimited approvals", () => {
    const call = { to: SELLER, data: `0x095ea7b3${"0".repeat(24)}${SELLER.slice(2).toLowerCase()}${"f".repeat(64)}` };
    const missing = evaluateCallPlan({ calls: [call] });
    expect(missing.findings.map((f) => f.code)).toContain("DATA_SUFFIX_MISSING");
    expect(missing.findings.map((f) => f.code)).toContain("APPROVAL_UNLIMITED");
    const once = evaluateCallPlan({ calls: [{ ...call, data: appendBuilderCode(call.data) }] });
    expect(once.builderCodeSuffix).toMatchObject({ count: 1, valid: true });
    expect(once.findings.map((f) => f.code)).not.toContain("DATA_SUFFIX_MISSING");
    const twice = evaluateCallPlan({ calls: [{ ...call, data: appendBuilderCode(call.data) + HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2) }] });
    expect(twice.findings.map((f) => f.code)).toContain("DATA_SUFFIX_DUPLICATED");
    const nested = evaluateCallPlan({ calls: [{ ...call, calls: [call] }] });
    expect(nested.findings.map((f) => f.code)).toContain("PLAN_NESTING_TOO_DEEP");
    expect(evaluateCallPlan({ calls: [] }).findings.map((f) => f.code)).toContain("PLAN_EMPTY");
  });
});

describe("0.11.0 clearance, Sepolia, timing, anchor and by-wallet", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPem = publicKey.export({ type: "spki", format: "pem" }).toString();

  function makeReceipt(overrides: Record<string, unknown> = {}) {
    const issuedMs = Date.parse("2026-12-31T00:00:00.000Z");
    const unsigned: Record<string, unknown> = {
      receiptId: `v8clr_${"a".repeat(12)}`,
      issuedAt: "2026-12-31T00:00:00.000Z",
      issuedAtMs: issuedMs,
      issuanceId: ISSUANCE_ID,
      expiresAt: "2026-12-31T00:01:00.000Z",
      receiptDigest: DIGEST,
      payment: {
        network: CLEARANCE_TESTNET_NETWORK,
        payer: SELLER,
        payTo: SELLER,
        asset: CLEARANCE_BASE_SEPOLIA_USDC,
        amount: "1000",
        resource: "https://seller.example/resource",
        scheme: "exact",
        paymentFlow: "authorization",
        payloadHash: DIGEST,
        requirementsHash: DIGEST,
        authorizationNonce: DIGEST,
        paymentNonce: DIGEST,
        authorizationHash: DIGEST,
      },
      ...overrides,
    };
    const value = cryptoSign(null, Buffer.from(canonicalJson(unsigned), "utf8"), privateKey).toString("base64url");
    return { ...unsigned, signature: { algorithm: "Ed25519", keyId: "key-1", value } };
  }

  it("verifies Sepolia receipts and rejects network or timing field tampering", () => {
    const receipt = makeReceipt();
    expect(verifyClearanceReceipt(receipt as never, [publicPem])).toMatchObject({ valid: true });
    expect(clearanceReceiptFieldReasons(makeReceipt({ payment: { ...(receipt.payment as object), network: "eip155:1" } }) as never)).toContain("network_not_supported");
    expect(clearanceReceiptFieldReasons(makeReceipt({ issuanceId: "v8iss_bad" }) as never)).toContain("issuance_id_malformed");
    expect(clearanceReceiptFieldReasons(makeReceipt({ issuedAtMs: 1.5 }) as never)).toContain("issued_at_ms_malformed");
    expect(clearanceReceiptFieldReasons(makeReceipt({ issuedAtMs: String(Date.parse("2026-12-31T00:00:00.000Z")) }) as never)).toContain("issued_at_ms_malformed");
    expect(clearanceReceiptFieldReasons(makeReceipt({ issuedAtMs: Date.parse("2026-12-31T00:00:02.000Z") }) as never)).toContain("issued_at_ms_mismatch");
    expect(clearanceReceiptFieldReasons(makeReceipt({ commercePaymentId: "bad id" }) as never)).toContain("commerce_payment_id_malformed");
  });

  it("binds commercePaymentId and reports expiry independently", () => {
    const receipt = makeReceipt({ commercePaymentId: "pay_12345678" });
    expect(checkClearanceReceiptBinding(receipt as never, { commercePaymentId: "pay_12345678", now: Date.parse("2026-12-31T00:00:10Z") })).toMatchObject({ ok: true });
    expect(checkClearanceReceiptBinding(receipt as never, { commercePaymentId: "pay_87654321", now: Date.parse("2026-12-31T00:00:10Z") }).reasons).toContain("commerce_payment_binding_mismatch");
    expect(checkClearanceReceiptBinding(receipt as never, { commercePaymentId: "pay_12345678", now: Date.parse("2026-12-31T00:02:00Z") })).toMatchObject({ ok: false, expired: true });
    expect(isAllowedClearanceTtl(604800)).toBe(true);
    expect(isAllowedClearanceTtl(31)).toBe(false);
  });

  it("computes and verifies anchor proofs; tampered proofs fail", () => {
    const leaf = computeReceiptAnchorLeaf({ receiptDigest: DIGEST.slice(2), issuanceId: ISSUANCE_ID, issuedAtMs: 1 });
    const other = computeReceiptAnchorLeaf({ receiptDigest: "d".repeat(64), issuanceId: ISSUANCE_ID, issuedAtMs: 2 });
    const { root } = computeReceiptAnchorRoot([leaf, other]);
    const proof = buildReceiptAnchorProof([leaf, other], leaf);
    expect(verifyReceiptAnchorProof(proof, { leaf, root })).toBe(true);
    expect(verifyReceiptAnchorProof({ ...proof, siblings: ["e".repeat(64)] }, { leaf })).toBe(false);
    expect(verifyReceiptAnchorProof({ ...proof, root: `0x${root}` }, { leaf })).toBe(true);
    expect(verifyReceiptAnchorProof({ root: "0xzz" })).toBe(false);
  });

  it("validates by-wallet inputs before any request and strips bad addresses", async () => {
    const fetchImpl = vi.fn();
    expect(await listClearanceReceiptsByWallet("not-an-address", { fetchImpl: fetchImpl as never })).toMatchObject({ ok: false, error: "address_malformed" });
    expect(await listClearanceReceiptsByWallet(SELLER, { limit: 101, fetchImpl: fetchImpl as never })).toMatchObject({ ok: false, error: "limit_malformed" });
    expect(await listClearanceReceiptsByWallet(SELLER, { cursor: "bad cursor", fetchImpl: fetchImpl as never })).toMatchObject({ ok: false, error: "cursor_malformed" });
    expect(await listClearanceReceiptsByWallet(SELLER, { network: "eip155:1", fetchImpl: fetchImpl as never })).toMatchObject({ ok: false, error: "network_not_supported" });
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("reports clearing scheme compatibility on Sepolia", () => {
    const receipt = { payment: { network: CLEARANCE_TESTNET_NETWORK, scheme: "clearing" } };
    expect(checkClearingCompatibility(receipt, { hasSelectableNonce: false })).toMatchObject({
      ok: true,
      supported: true,
      canBind: true,
      selectableNonce: false,
      fallback: "none",
    });
    expect(checkClearingCompatibility({ payment: { network: "eip155:1" } })).toMatchObject({ ok: false, supported: false });
  });
});

describe("0.11.0 Builder Code once, focus helpers and filters", () => {
  it("sends raw data and dataSuffix from the viem signer and appends once elsewhere", async () => {
    const sendTransaction = vi.fn(async () => `0x${"3".repeat(64)}`);
    const signer = createViemPermitSigner({
      walletClient: { sendTransaction },
      buildTransaction: () => ({ to: SELLER, data: "0x12345678" }),
    });
    await signer({ permit: { permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa" }, dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX } as unknown as SignContext);
    const tx = sendTransaction.mock.calls[0][0] as Record<string, unknown>;
    expect(tx.data).toBe("0x12345678");
    expect(tx.dataSuffix).toBe(HIRE_BUILDER_CODE_DATA_SUFFIX);
    const raw = appendBuilderCode("0x12345678");
    expect(countBuilderCodeSuffix(raw)).toBe(1);
    expect(countBuilderCodeSuffix(appendBuilderCode(raw))).toBe(1);
    expect(countBuilderCodeSuffix("0xzz")).toBe(0);
  });

  it("checks every example userOp appends the suffix and none passes capabilities", () => {
    for (const file of [
      "../examples/universal-erc7579-hook/install-universal-hook.ts",
      "../examples/zerodev-kernel-hook/install-hook.ts",
      "../examples/zerodev-receipt-demo/live-sepolia.ts",
    ]) {
      const source = readFileSync(fileURLToPath(new URL(file, import.meta.url)), "utf8");
      expect(source).toMatch(/sendUserOperation\(\{\s*callData: appendBuilderCodeIdempotent\(/);
      expect(source).not.toMatch(/sendUserOperation\(\{[\s\S]{0,160}capabilities:/);
    }
  });

  it("returns errors from agent builder code registration instead of throwing", async () => {
    const bad = await registerAgentBuilderCode("0x123");
    expect(bad).toMatchObject({ ok: false, code: "invalid_address" });
    const fetchImpl = vi.fn(async () => Response.json({ ok: true }));
    const good = await registerAgentBuilderCode(SELLER, { fetchImpl: fetchImpl as unknown as typeof fetch });
    expect(good).toMatchObject({ ok: true, walletAddress: SELLER.toLowerCase() });
    expect(String(fetchImpl.mock.calls[0][0])).toBe("https://api.base.dev/v1/agents/builder-codes");
    const failed = await registerAgentBuilderCode(SELLER, {
      fetchImpl: (async () => new Response("nope", { status: 500 })) as unknown as typeof fetch,
    });
    expect(failed).toMatchObject({ ok: false, code: "http_error", status: 500 });
    expect(HIRE_BUILDER_CODE).toBe("bc_32m3uifx");
  });

  it("exposes focus-area fields and Live Record view filters", () => {
    expect(hasTokenizedStockFields({ oraclePaused: true })).toBe(true);
    expect(hasLaunchpadB20Fields({ supplyCap: "1" })).toBe(true);
    expect(holderEligibilityAllows({ holderEligibility: { holder: { eligible: false } } })).toBe(false);
    expect(holderEligibilityAllows({ holderEligibility: { holder: { eligible: true }, sender: { eligible: true }, receiver: { eligible: true } } })).toBe(true);
    expect(filterTokenizedStocksRecords([{ track: "stocks" }, { track: "crypto" }])).toHaveLength(1);
    expect(filterVaultDepositFlows([{ kind: "deposit" }, { kind: "withdrawal" }, { kind: "fill" }])).toHaveLength(2);
    expect(filterPredictionPermits([{ category: "predictions" }, {}])).toHaveLength(1);
  });
});
