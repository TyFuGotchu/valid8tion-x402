import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import {
  LIVE_RECORD_CHAIN_ID,
  LIVE_RECORD_METHODOLOGY_HASH,
  LIVE_RECORD_ROUTES,
  LiveRecordApiError,
  LiveRecordClient,
  TradePermitGuardError,
  appendBuilderCode,
  computeIntentHash,
  computeLedgerRoot,
  computePermitPolicyHash,
  computeStateHash,
  createAsyncPermitSigner,
  createViemPermitSigner,
  evaluateRecord,
  liveRecordCanonicalJson,
  recomputeMetrics,
  verifyExecution,
  verifyLedgerRoot,
  verifyPermit,
  verifyRecord,
  verifyStatement,
  verifyStatementChain,
  withTradePermit,
  type AssetState,
  type LedgerEvent,
  type PermitRequestInput,
  type SignContext,
} from "./live-record.js";

const vectors = JSON.parse(readFileSync("test-fixtures/live-record/vectors.json", "utf8"));
const rows = vectors.metrics.rows as LedgerEvent[];
const SEED = "8f1c0e5d5a5b4c3d2e1f00112233445566778899aabbccddeeff001122334455";
const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
const privateKey = createPrivateKey({ key: Buffer.concat([prefix, Buffer.from(SEED, "hex")]), format: "der", type: "pkcs8" });
const publicRaw = Buffer.from(
  createPublicKey(privateKey).export({ format: "der", type: "spki" })
).subarray(-32);
const keyId = `v8clr_${createHash("sha256").update(publicRaw).digest("hex").slice(0, 16)}`;
const publicKey = publicRaw.toString("base64url");
const keys = [{ keyId, publicKey }];

function signObject(unsigned: Record<string, unknown>): Record<string, unknown> {
  const payload = { ...unsigned, keyId };
  const signature = cryptoSign(null, Buffer.from(liveRecordCanonicalJson(payload), "utf8"), privateKey).toString("base64url");
  return { ...payload, signature };
}

const wallet = vectors.nvdaSwapFixture.wallet as string;
const usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const nvda = vectors.nvdaSwapFixture.token as string;
const router = vectors.nvdaSwapFixture.router as string;

const state: AssetState = {
  address: nvda,
  symbol: "NVDAc",
  listed: true,
  uiMultiplier: "1000000000000000000",
  pendingMultiplier: null,
  pendingEffectiveAt: null,
  pausedFeatures: [],
  policyIds: ["0x" + "7".repeat(64)],
  oraclePaused: false,
  feedPriceMicros: vectors.nvdaSwapFixture.feedPriceMicros,
  feedUpdatedAt: vectors.nvdaSwapFixture.blockTime,
  poolPriceMicros: vectors.nvdaSwapFixture.promptPoolPriceMicros,
  gapBps: vectors.nvdaSwapFixture.gapBps,
  session: "closed",
  asOf: vectors.nvdaSwapFixture.blockTime,
  block: vectors.nvdaSwapFixture.block,
};

const permitRequest: PermitRequestInput = {
  wallet,
  recordId: "rec_aaaaaaaaaaaaaaaaaaaaaaaa",
  sellToken: usdc,
  buyToken: nvda,
  sellAmountRaw: vectors.nvdaSwapFixture.usdcOutRaw,
  minBuyAmountRaw: vectors.nvdaSwapFixture.nvdaInRaw,
  spender: router,
  recipient: wallet,
  policy: {
    allowedSpenders: [router],
    maxTradeUsdCents: 2_000_000,
    maxGapBps: 500,
  },
  mode: "enforce",
};

function buildPermit(overrides: Record<string, unknown> = {}, now = vectors.nvdaSwapFixture.blockTime as number): Record<string, unknown> {
  const intentHash = computeIntentHash({
    wallet: permitRequest.wallet,
    sellToken: permitRequest.sellToken,
    buyToken: permitRequest.buyToken,
    sellAmountRaw: permitRequest.sellAmountRaw,
    minBuyAmountRaw: permitRequest.minBuyAmountRaw,
    spender: permitRequest.spender,
    recipient: permitRequest.recipient,
  });
  return signObject({
    schema: "valid8.trade-permit.v1",
    permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa",
    chainId: LIVE_RECORD_CHAIN_ID,
    wallet,
    recordId: permitRequest.recordId,
    intentHash,
    policyHash: computePermitPolicyHash(permitRequest.policy),
    stateHash: computeStateHash(state),
    stateBlock: vectors.nvdaSwapFixture.block,
    decision: "allow",
    reasons: [],
    mode: "enforce",
    issuedAt: now,
    expiresAt: now + 120,
    ...overrides,
  });
}

function buildStatement(overrides: Record<string, unknown> = {}, now = vectors.nvdaSwapFixture.blockTime as number): Record<string, unknown> {
  return signObject({
    ...(vectors.statement.unsigned as Record<string, unknown>),
    keyId,
    ...overrides,
  });
}

function makeClient(responses: Array<[number, unknown]>, options: Record<string, unknown> = {}) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init: init ?? {} });
    const next = responses.length > 1 ? responses.shift()! : responses[0];
    return new Response(JSON.stringify(next[1]), { status: next[0], headers: { "content-type": "application/json" } });
  });
  const client = new LiveRecordClient({
    baseUrl: "https://valid8tion.xyz",
    fetchImpl: fetchImpl as unknown as typeof fetch,
    retryDelayMs: 0,
    ...options,
  });
  return { client, calls, fetchImpl };
}

describe("Live Record vendored vectors", () => {
  it("vendors the site vectors byte for byte and pins the file hash", () => {
    const bytes = readFileSync("test-fixtures/live-record/vectors.json");
    expect(createHash("sha256").update(bytes).digest("hex")).toBe(
      "684aca7db33aee487002c34267c9855a523b0003b5e2dcaad0b91020b9655a8d"
    );
    expect(vectors.schema).toBe("valid8.live-record.vectors.v1");
    expect(vectors.methodology.hash).toBe(LIVE_RECORD_METHODOLOGY_HASH);
  });

  it("verifies the signed statement vector and computes its hash", () => {
    const vectorStatement = {
      ...(vectors.statement.unsigned as Record<string, unknown>),
      keyId: vectors.statement.keyId,
      signature: vectors.statement.signature,
    };
    expect(verifyStatement(vectorStatement, [vectors.key?.publicKey ?? (publicRaw.toString("base64url"))])).toEqual({
      valid: true,
      reasons: [],
      schema: "valid8.live-statement.v1",
      keyId,
    });
    expect(verifyStatement(vectorStatement, keys).valid).toBe(true);
    expect(verifyStatement(vectorStatement, [{ keyId: "v8clr_0000000000000000", publicKey }]).reasons).toContain("key_id_mismatch");
  });

  it("reproduces ledger root and every statement metric from the published methodology", () => {
    expect(computeLedgerRoot(rows)).toBe(vectors.metrics.ledgerRoot);
    const metrics = recomputeMetrics(rows, {
      startValueUsdCents: 0,
      permits: { issued: 3, matched: 2, mismatched: 0 },
      benchmark: {
        startPriceMicros: vectors.metrics.benchmarkHoldingWeth.startMicros,
        endPriceMicros: vectors.metrics.benchmarkHoldingWeth.endMicros,
      },
    });
    expect(metrics).toEqual(vectors.metrics.expected);
    expect(verifyLedgerRoot(rows, vectors.metrics.ledgerRoot)).toEqual({
      valid: true,
      reasons: [],
      ledgerRoot: vectors.metrics.ledgerRoot,
      expected: vectors.metrics.ledgerRoot,
    });
    expect(verifyLedgerRoot([{ ...rows[0], valueUsdCents: 1 }], vectors.metrics.ledgerRoot).reasons).toContain("ledger_root_mismatch");
  });

  it("matches the site permit hashes and execution vectors", () => {
    const expected = vectors.permit;
    const intentHash = computeIntentHash({
      wallet,
      sellToken: usdc,
      buyToken: nvda,
      sellAmountRaw: vectors.nvdaSwapFixture.usdcOutRaw,
      minBuyAmountRaw: vectors.nvdaSwapFixture.nvdaInRaw,
      spender: router,
      recipient: wallet,
    });
    expect(intentHash).toBe(expected.allow.intentHash);
    expect(computeStateHash(state)).toBe(expected.stateHash);
    const resolvedPolicy = expected.allow.resolvedPolicy as Record<string, unknown>;
    expect(computePermitPolicyHash(resolvedPolicy)).toBe(expected.allow.policyHash);
    expect(computePermitPolicyHash(permitRequest.policy)).toBe(expected.allow.policyHash);
    expect(vectors.execution.matched).toEqual({ result: "matched", reasons: [] });
    expect(vectors.execution.expired).toEqual({ result: "late", reasons: ["EXPIRED"] });
  });
});

describe("Live Record offline verification", () => {
  it("verifies a signed record and rejects tampered, wrong schema and non-canonical values", () => {
    const record = signObject({
      schema: "valid8.live-record.v1",
      recordId: "rec_aaaaaaaaaaaaaaaaaaaaaaaa",
      chainId: 8453,
      wallet,
      agentId: null,
      track: "crypto",
      name: "Agent Record",
      startBlock: 76000000,
      startTime: 1793000000,
      policyHash: null,
      status: "active",
      closedBlock: null,
    });
    expect(verifyRecord(record, keys)).toEqual({ valid: true, reasons: [], schema: "valid8.live-record.v1", keyId });
    expect(verifyRecord({ ...record, name: "Tampered" }, keys).reasons).toContain("signature_invalid");
    expect(verifyRecord({ ...record, schema: "valid8.live-statement.v1" }, keys).reasons).toContain("schema_mismatch");
    expect(verifyRecord({ ...record, extra: true }, keys).reasons).toContain("unknown_field");
    expect(verifyRecord({ ...record, wallet: wallet.toUpperCase() }, keys).reasons).toContain("wallet_malformed");
    const missing = { ...record };
    delete missing.name;
    expect(verifyRecord(missing, keys).reasons).toContain("missing_field");
    const floatRecord = signObject({
      ...record,
      signature: undefined,
      startBlock: 1.5,
    });
    expect(verifyRecord(floatRecord, keys).reasons).toContain("non_canonical");
    expect(verifyRecord(record, [{ keyId: "v8clr_0000000000000000", publicKey }]).reasons).toContain("key_id_mismatch");
  });

  it("verifies statement chains and rejects mismatched prevStatementHash links", () => {
    const first = buildStatement() as Record<string, unknown>;
    const firstHash = createHash("sha256").update(liveRecordCanonicalJson({ ...first, signature: undefined })).digest("hex");
    const unsignedFirst = { ...first };
    delete unsignedFirst.signature;
    const correctHash = createHash("sha256").update(liveRecordCanonicalJson(unsignedFirst), "utf8").digest("hex");
    void firstHash;
    const second = buildStatement({ seq: 2, prevStatementHash: correctHash, asOf: 1793606600 });
    const chain = verifyStatementChain([first, second], keys);
    expect(chain.valid).toBe(true);
    expect(chain.verified).toBe(2);
    const broken = verifyStatementChain([first, buildStatement({ seq: 2, prevStatementHash: "0".repeat(64) })], keys);
    expect(broken.valid).toBe(false);
    expect(broken.reasons).toContain("prev_hash_mismatch");
    expect(verifyStatementChain([second], keys).reasons).toContain("prev_hash_mismatch");
  });

  it("verifies permits and executions, rejects expired permits and tampered fields", () => {
    const now = vectors.nvdaSwapFixture.blockTime as number;
    const permit = buildPermit();
    expect(verifyPermit(permit, keys, now + 1)).toEqual({ valid: true, reasons: [], schema: "valid8.trade-permit.v1", keyId });
    expect(verifyPermit(permit, keys, now + 121).reasons).toContain("EXPIRED");
    expect(verifyPermit({ ...permit, decision: "hold" }, keys, now + 1).reasons).toContain("signature_invalid");
    expect(verifyPermit({ ...permit, reasons: ["UNKNOWN_CODE"] }, keys, now + 1).reasons).toContain("signature_invalid");
    expect(verifyPermit({ ...permit, extra: 1 }, keys, now + 1).reasons).toContain("unknown_field");
    const execution = signObject({
      schema: "valid8.trade-execution.v1",
      permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa",
      txHash: vectors.nvdaSwapFixture.txHash,
      block: vectors.nvdaSwapFixture.block,
      result: "matched",
      reasons: [],
    });
    expect(verifyExecution(execution, keys)).toEqual({ valid: true, reasons: [], schema: "valid8.trade-execution.v1", keyId });
    expect(verifyExecution({ ...execution, result: "late" }, keys).reasons).toContain("signature_invalid");
    expect(verifyExecution({ ...execution, schema: "valid8.live-record.v1" }, keys).reasons).toContain("schema_mismatch");
    expect(verifyExecution({ ...execution, txHash: "0x1234" }, keys).reasons).toContain("tx_hash_malformed");
    expect(verifyPermit(permit, keys, now + 1).valid).toBe(true);
  });

  it("handles oversized and malformed inputs without throwing", () => {
    expect(verifyRecord(null, keys).valid).toBe(false);
    expect(verifyStatement({ schema: "valid8.live-statement.v1", metrics: { fills: 1 } }, keys).valid).toBe(false);
    expect(verifyPermit({ schema: "valid8.trade-permit.v1", reasons: new Array(100).fill("EXPIRED") }, keys).valid).toBe(false);
    expect(verifyExecution({ schema: "valid8.trade-execution.v1", signature: "x".repeat(10_000) }, keys).valid).toBe(false);
    expect(verifyRecord({ schema: "unknown" }, keys).reasons).toContain("schema_mismatch");
    expect(verifyLedgerRoot([], "0".repeat(64)).valid).toBe(false);
    expect(() => recomputeMetrics(rows, { permits: { issued: 1.5, matched: 0, mismatched: 0 } })).toThrow(TypeError);
  });
});

describe("Live Record record rule", () => {
  const statement = { ...(vectors.statement.unsigned as Record<string, unknown>), asOf: 1793606598 };

  it("passes when every caller requirement is met", () => {
    const result = evaluateRecord(statement, {
      minDays: 10,
      recordStartTime: 1793606598 - 11 * 86_400,
      minFills: 3,
      minCoverageBps: 7500,
      maxDrawdownBps: 1010,
      maxMedianExecCostBps: 40,
      maxPermitMismatches: 0,
      maxFillsWithoutPermit: 1,
      maxExcludedFills: 1,
    });
    expect(result.pass).toBe(true);
    expect(result.reasons).toEqual([]);
    expect(result.ageDays).toBe(11);
  });

  it("fails with reasons when requirements are not met", () => {
    const result = evaluateRecord(statement, {
      minDays: 30,
      recordStartTime: 1793606598 - 11 * 86_400,
      minFills: 4,
      minCoverageBps: 8000,
      maxDrawdownBps: 100,
      maxMedianExecCostBps: 10,
      maxPermitMismatches: 0,
      maxFillsWithoutPermit: 0,
      maxExcludedFills: 0,
    });
    expect(result.pass).toBe(false);
    expect(result.reasons).toEqual(
      expect.arrayContaining([
        "MIN_DAYS",
        "MIN_FILLS",
        "MIN_COVERAGE",
        "MAX_DRAWDOWN",
        "MAX_EXEC_COST",
        "FILLS_WITHOUT_PERMIT",
        "EXCLUDED_FILLS",
      ])
    );
  });

  it("rejects invalid requirements and missing metrics", () => {
    expect(() => evaluateRecord(statement, { minFills: -1 })).toThrow(TypeError);
    expect(() => evaluateRecord(statement, { minFills: 1.5 })).toThrow(TypeError);
    expect(() => evaluateRecord({}, { minFills: 1 })).toThrow(TypeError);
  });
});

describe("Live Record client", () => {
  it("covers every route with the integrator header and strict parameters", async () => {
    const recordId = "rec_aaaaaaaaaaaaaaaaaaaaaaaa";
    const permitId = "pmt_aaaaaaaaaaaaaaaaaaaaaaaa";
    const responses: Array<[number, unknown]> = [
      [200, { product: "Valid8 Live Record" }],
      [200, { nonce: "n", message: "m", expiresAt: 1 }],
      [201, { ok: true }],
      [200, { records: [], nextCursor: null }],
      [200, { record: {} }],
      [200, { record: {} }],
      [200, { ok: true }],
      [200, { statements: [], nextCursor: null }],
      [200, { rows: [], nextCursor: null }],
      [200, { valid: true }],
      [200, { stocks: [] }],
      [200, { state: {} }],
      [200, { windows: [] }],
      [200, { permit: { permitId } }],
      [201, { ok: true, execution: { permitId } }],
      [200, { results: [] }],
    ];
    const { client, calls } = makeClient(responses, { integrator: "agent-1" });
    await client.getDiscovery();
    await client.createChallenge({ wallet });
    await client.registerRecord({ wallet });
    await client.listRecords({ track: "crypto", limit: 5 });
    await client.getRecord(recordId);
    await client.getRecordByWallet(wallet);
    await client.closeRecord(recordId, { wallet, signature: "0x", nonce: "n" });
    await client.listStatements(recordId);
    await client.getLedger(recordId);
    await client.verify({ statement: {} });
    await client.listStocks();
    await client.getStock(nvda);
    await client.getOffhours({ address: nvda });
    await client.createTradePermit(permitRequest);
    await client.submitExecution(permitId, vectors.nvdaSwapFixture.txHash);
    await client.batchRecords({ recordIds: [recordId] });
    expect(calls.map((call) => call.url.replace("https://valid8tion.xyz", ""))).toEqual([
      LIVE_RECORD_ROUTES.discovery,
      LIVE_RECORD_ROUTES.challenge,
      LIVE_RECORD_ROUTES.records,
      `${LIVE_RECORD_ROUTES.records}?track=crypto&limit=5`,
      `/api/v1/records/${recordId}`,
      `/api/v1/records/by-wallet/${wallet}`,
      `/api/v1/records/${recordId}/close`,
      `/api/v1/records/${recordId}/statements`,
      `/api/v1/records/${recordId}/ledger`,
      LIVE_RECORD_ROUTES.verify,
      LIVE_RECORD_ROUTES.stocks,
      `/api/v1/stocks/${nvda}`,
      `${LIVE_RECORD_ROUTES.offhours}?address=${nvda}`,
      LIVE_RECORD_ROUTES.permits,
      `/api/v1/trade-permits/${permitId}/execution`,
      LIVE_RECORD_ROUTES.batch,
    ]);
    for (const call of calls) {
      expect((call.init.headers as Record<string, string>)["X-Valid8-Integrator"]).toBe("agent-1");
    }
    await expect(client.getRecord("bad")).rejects.toThrow(TypeError);
    await expect(client.getStock("bad")).rejects.toThrow(TypeError);
    await expect(client.submitExecution("bad", "0x00")).rejects.toThrow(TypeError);
  });

  it("retries idempotent GET reads on 5xx but does not retry POST", async () => {
    const get = makeClient([[503, { error: "DOWN" }], [200, { record: { recordId: "rec_aaaaaaaaaaaaaaaaaaaaaaaa" } }]]);
    const record = await get.client.getRecord("rec_aaaaaaaaaaaaaaaaaaaaaaaa");
    expect(record.record).toBeTruthy();
    expect(get.fetchImpl).toHaveBeenCalledTimes(2);
    const post = makeClient([[503, { error: "DOWN" }]]);
    await expect(post.client.createChallenge({ wallet })).rejects.toBeInstanceOf(LiveRecordApiError);
    expect(post.fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("uses the paid fetch path for x402 routes and enforces a client spend limit", async () => {
    const paidFetch = vi.fn(async () => new Response(JSON.stringify({ permit: { permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa" } }), { status: 200 }));
    const { client } = makeClient([], { paidFetch, spendLimitAtomic: "5000" });
    const permit = await client.createTradePermit(permitRequest);
    expect(permit.permitId).toBe("pmt_aaaaaaaaaaaaaaaaaaaaaaaa");
    expect(paidFetch).toHaveBeenCalledTimes(1);
    expect(client.spentUsdcAtomic).toBe(5000n);
    await expect(client.batchRecords({ recordIds: [] })).rejects.toMatchObject({ code: "SPEND_LIMIT" });
  });

  it("pages with bounded cursor helpers and stops on repeated cursors", async () => {
    const recordId = "rec_aaaaaaaaaaaaaaaaaaaaaaaa";
    const first = makeClient([
      [200, { records: [1], nextCursor: "p2" }],
      [200, { records: [2], nextCursor: "p2" }],
    ]);
    const items: unknown[] = [];
    for await (const item of first.client.iterateRecords()) items.push(item);
    expect(items).toEqual([1, 2]);
    expect(first.fetchImpl).toHaveBeenCalledTimes(2);
    const statements = makeClient([[200, { statements: [{ seq: 1 }], nextCursor: null }]]);
    const list: unknown[] = [];
    for await (const item of statements.client.iterateStatements(recordId)) list.push(item);
    expect(list).toEqual([{ seq: 1 }]);
  });
});

describe("Live Record signer guard", () => {
  const now = vectors.nvdaSwapFixture.blockTime as number;

  function clientWithPermit(permit: unknown) {
    const { client } = makeClient([[200, { permit }]]);
    return client;
  }

  it("signs in enforce mode on allow and submits the txHash without blocking", async () => {
    const permit = buildPermit();
    const { client, calls } = makeClient([[200, { permit }], [201, { execution: { permitId: permit.permitId } }]]);
    const sign = vi.fn(async (context: SignContext) => ({ txHash: vectors.nvdaSwapFixture.txHash, decision: context.decision }));
    const result = await withTradePermit(sign, { client, request: permitRequest, keys, now, stateReader: async () => state });
    expect(result.signed).toBe(true);
    expect(result.permit?.permitId).toBe(permit.permitId);
    expect(sign).toHaveBeenCalledTimes(1);
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(calls.some((call) => call.url.includes("/execution"))).toBe(true);
  });

  it("refuses to sign on hold, unknown and verification failures in enforce mode", async () => {
    const sign = vi.fn(async () => "0x" + "1".repeat(64));
    const holdPermit = buildPermit({ decision: "hold", reasons: ["GAP_EXCEEDED"] });
    await expect(withTradePermit(sign, { client: clientWithPermit(holdPermit), request: permitRequest, keys, now })).rejects.toMatchObject({ code: "PERMIT_HOLD" });
    const unknownPermit = buildPermit({ decision: "unknown", reasons: ["FEED_MISSING"] });
    await expect(withTradePermit(sign, { client: clientWithPermit(unknownPermit), request: permitRequest, keys, now })).rejects.toMatchObject({ code: "PERMIT_UNKNOWN" });
    const tampered = { ...buildPermit(), decision: "allow" };
    await expect(withTradePermit(sign, { client: clientWithPermit(tampered), request: { ...permitRequest, sellAmountRaw: "1" }, keys, now })).rejects.toBeInstanceOf(TradePermitGuardError);
    await expect(withTradePermit(sign, { client: clientWithPermit(buildPermit()), request: permitRequest, keys, now: now + 500 })).rejects.toMatchObject({ code: "VERIFICATION_FAILED", reasons: expect.arrayContaining(["EXPIRED"]) });
    const wrongKey = [{ keyId, publicKey: "A".repeat(43) }];
    await expect(withTradePermit(sign, { client: clientWithPermit(buildPermit()), request: permitRequest, keys: wrongKey, now })).rejects.toMatchObject({ code: "VERIFICATION_FAILED" });
    await expect(withTradePermit(sign, { client: clientWithPermit(buildPermit()), request: permitRequest, keys, now, stateReader: async () => ({ ...state, pausedFeatures: ["TRANSFER"] }) })).rejects.toMatchObject({ code: "STATE_CHANGED" });
    expect(sign).not.toHaveBeenCalled();
  });

  it("refuses in enforce mode on a network error and signs with a report in shadow mode", async () => {
    const sign = vi.fn(async () => "0x" + "2".repeat(64));
    const failing = makeClient([[503, { error: "DOWN" }]]);
    await expect(withTradePermit(sign, { client: failing.client, request: permitRequest, keys, now })).rejects.toMatchObject({ code: "NETWORK_ERROR" });
    expect(sign).not.toHaveBeenCalled();
    const reports: unknown[] = [];
    const shadow = makeClient([[200, { permit: buildPermit({ decision: "hold", reasons: ["GAP_EXCEEDED"] }) }]]);
    const result = await withTradePermit(sign, {
      client: shadow.client,
      request: { ...permitRequest, mode: "shadow" },
      keys,
      now,
      onReport: (report) => reports.push(report),
      submitExecution: false,
    });
    expect(result.signed).toBe(true);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(reports.at(-1)).toMatchObject({ signed: true, decision: "hold", mode: "shadow" });
  });

  it("ships a generic async adapter and a viem adapter with Builder Code suffix", async () => {
    const context = {
      permit: { permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa" },
      dataSuffix: "0x62635f33326d33756966780b0080218021802180218021802180218021",
    } as unknown as SignContext;
    const generic = createAsyncPermitSigner(async () => ({ txHash: vectors.nvdaSwapFixture.txHash }));
    await expect(generic(context)).resolves.toMatchObject({ txHash: vectors.nvdaSwapFixture.txHash });
    const sendTransaction = vi.fn(async () => "0x" + "3".repeat(64));
    const viem = createViemPermitSigner({
      walletClient: { sendTransaction },
      buildTransaction: () => ({ to: router, data: "0x12345678" }),
    });
    const sent = await viem(context);
    expect(sent.txHash).toBe("0x" + "3".repeat(64));
    const tx = sendTransaction.mock.calls[0][0] as Record<string, unknown>;
    expect(tx.dataSuffix).toBe("0x62635f33326d33756966780b0080218021802180218021802180218021");
    expect(tx.data).toBe("0x12345678");
    expect(appendBuilderCode(tx.data as string)).toBe(
      "0x12345678" + "62635f33326d33756966780b0080218021802180218021802180218021"
    );
    expect(appendBuilderCode(appendBuilderCode(tx.data as string))).toBe(appendBuilderCode(tx.data as string));
    expect(() => appendBuilderCode("0xzz")).toThrow(TypeError);
  });

  it("validates request inputs and clocks strictly", async () => {
    const client = clientWithPermit(buildPermit());
    const sign = vi.fn(async () => "0x" + "4".repeat(64));
    await expect(withTradePermit(sign, { client, request: { ...permitRequest, sellAmountRaw: "-1" }, keys })).rejects.toThrow(TypeError);
    await expect(withTradePermit(sign, { client, request: { ...permitRequest, sellAmountRaw: "01" }, keys })).rejects.toThrow(TypeError);
    await expect(withTradePermit(sign, { client, request: { ...permitRequest, recipient: wallet.toUpperCase() }, keys })).rejects.toThrow(TypeError);
    await expect(withTradePermit(sign, { client, request: permitRequest, keys, now: -1 })).rejects.toThrow(TypeError);
    await expect(withTradePermit(sign, { client, request: permitRequest, keys: [] })).rejects.toThrow(TypeError);
  });
});
