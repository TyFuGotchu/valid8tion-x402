import { createPrivateKey, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import {
  HIRE_BUILDER_CODE_DATA_SUFFIX,
  HIRE_DISCLAIMER,
  HIRE_ROUTER_ALLOWLIST,
  HireAgentClient,
  TradePermitGuardError,
  buildHirePermission,
  buildHirePermissions,
  computeHireSwitchEventHash,
  createHiredAsyncSigner,
  getHireAssignments,
  getHireLimits,
  hireAgentAuthMessage,
  hireTierForHolder,
  minimumOutForReference,
  minimumOutSatisfies,
  summarizeHirePermission,
  tokensNeededForUsdCeiling,
  verifyHireSwitchEvent,
  withHiredTradePermit,
} from "./hire.js";
import {
  LIVE_RECORD_CHAIN_ID,
  LiveRecordClient,
  computeIntentHash,
  computePermitPolicyHash,
  computeStateHash,
  type AssetState,
  type PermitRequestInput,
  type SignContext,
} from "./live-record.js";

const vectors = JSON.parse(readFileSync("test-fixtures/hire/vectors.json", "utf8"));
const keys = [{ keyId: vectors.key.keyId, publicKey: vectors.key.publicKeyBase64Url }];

const account = "0xaaa0000000000000000000000000000000000001";
const agentKey = "0xbbb0000000000000000000000000000000000002";
const agent2 = "0xccc0000000000000000000000000000000000003";
const usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const weth = "0x4200000000000000000000000000000000000006";
const router = HIRE_ROUTER_ALLOWLIST[0].address;
const state: AssetState = {
  address: weth,
  symbol: "WETH",
  listed: true,
  uiMultiplier: "1000000000000000000",
  pendingMultiplier: null,
  pendingEffectiveAt: null,
  pausedFeatures: [],
  policyIds: [],
  oraclePaused: false,
  feedPriceMicros: "3000000000",
  feedUpdatedAt: 1793606598,
  poolPriceMicros: "3000000000",
  gapBps: 0,
  session: "open",
  asOf: 1793606598,
  block: 76124633,
};
const now = 1793606598;

function signWithTestKey(unsigned: Record<string, unknown>): Record<string, unknown> {
  // Uses the frozen test key through a deterministic canonical payload and Node crypto.
  const seed = vectors.key.testSeed as string;
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const payload = { ...unsigned, keyId: vectors.key.keyId };
  const write = (value: unknown): string => {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(write).join(",")}]`;
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((k) => `${JSON.stringify(k)}:${write(record[k])}`).join(",")}}`;
  };
  const canonical = write(payload);
  const signature = cryptoSign(null, Buffer.from(canonical, "utf8"), key).toString("base64url");
  return { ...payload, signature };
}

function makePermit(overrides: Record<string, unknown> = {}) {
  const request: Omit<PermitRequestInput, "wallet" | "mode"> = {
    recordId: "rec_aaaaaaaaaaaaaaaaaaaaaaaa",
    sellToken: usdc,
    buyToken: weth,
    sellAmountRaw: "10000000",
    minBuyAmountRaw: "3000000000000000",
    spender: router,
    recipient: account,
    policy: { allowedTokens: [usdc, weth], maxTradeUsdCents: 5000, maxDailyUsdCents: 15000 },
  };
  const wallet = account;
  const intentHash = computeIntentHash({
    wallet,
    sellToken: usdc,
    buyToken: weth,
    sellAmountRaw: request.sellAmountRaw,
    minBuyAmountRaw: request.minBuyAmountRaw,
    spender: router,
    recipient: account,
  });
  const permit = signWithTestKey({
    schema: "valid8.trade-permit.v1",
    permitId: "pmt_aaaaaaaaaaaaaaaaaaaaaaaa",
    chainId: LIVE_RECORD_CHAIN_ID,
    wallet,
    recordId: request.recordId,
    intentHash,
    policyHash: computePermitPolicyHash(request.policy),
    stateHash: computeStateHash(state),
    stateBlock: 76124633,
    decision: "allow",
    reasons: [],
    mode: "enforce",
    issuedAt: now,
    expiresAt: now + 120,
    ...overrides,
  });
  return { request, permit };
}

const assignment = {
  hireId: "hire_aaaaaaaaaaaaaaaaaaaaaaaa",
  listingId: "lst_aaaaaaaaaaaaaaaaaaaaaaaa",
  account,
  track: "crypto",
  status: "active",
  limits: {
    lossLimitBps: 1000,
    maxTradeUsdCents: 5000,
    maxDailyUsdCents: 15000,
    allowedTokens: [usdc, weth],
    delegatedValueUsdCents: 100000,
    peakValueUsdCents: 100000,
    currentValueUsdCents: 100000,
    valueUpdatedAt: now,
  },
  permission: vectors.permission.expected,
  permitPolicy: { allowedTokens: [usdc, weth], maxTradeUsdCents: 5000, maxDailyUsdCents: 15000 },
  nextPaymentAt: now + 86_400,
  graceUntil: null,
  requirement: "Request a Valid8 trade permit before every trade.",
  disclaimer: HIRE_DISCLAIMER,
};

function fakeAgent(assignments: unknown[] = [assignment]) {
  const calls: Array<{ url: string; headers: Record<string, string> }> = [];
  const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), headers: (init?.headers ?? {}) as Record<string, string> });
    return new Response(JSON.stringify({ ok: true, assignments }), { status: 200, headers: { "content-type": "application/json" } });
  });
  const agent = new HireAgentClient({
    agentKey,
    signMessage: async ({ message }) => {
      expect(message).toContain("Valid8 Hire agent access");
      return "0x" + "ab".repeat(65);
    },
    fetchImpl: fetch as unknown as typeof fetch,
    now: () => now,
    nonce: () => "0123456789abcdef",
  });
  return { agent, calls, fetch };
}

function fakePermitClient(permit: unknown) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, init: init ?? {} });
    if (url.includes("/execution")) {
      return new Response(JSON.stringify({ execution: { permitId: permit && (permit as { permitId?: string }).permitId } }), { status: 201 });
    }
    if (url.includes("/api/v1/hire/assignments")) {
      return new Response(JSON.stringify({ ok: true, assignments: [assignment] }), { status: 200 });
    }
    return new Response(JSON.stringify({ permit }), { status: 200 });
  });
  const client = new LiveRecordClient({
    baseUrl: "https://valid8tion.xyz",
    fetchImpl: fetchImpl as unknown as typeof fetch,
    retryDelayMs: 0,
  });
  return { client, calls, fetchImpl };
}

describe("Hire frozen vectors and permission objects", () => {
  it("pins the frozen vector file and matches the site permission object exactly", () => {
    expect(vectors.builderCode).toBe("bc_32m3uifx");
    expect(vectors.dataSuffix).toBe(HIRE_BUILDER_CODE_DATA_SUFFIX);
    const built = buildHirePermission(vectors.permission.input);
    expect(built).toEqual(vectors.permission.expected);
    expect(summarizeHirePermission(built)).toEqual(vectors.permission.summary);
  });

  it("returns the permission list and plain-language summary for multiple agents", () => {
    const built = buildHirePermissions(vectors.permissions.input);
    expect(built).toEqual(vectors.permissions.expected);
    expect(built.disclaimer).toBe(HIRE_DISCLAIMER);
    expect(built.disclaimer).toContain("Not financial advice. Agents can lose money. Past results do not predict future results.");
    expect(built.permissions).toHaveLength(2);
    expect(built.summary[0].cannot).toContain("Withdraw funds.");
    expect(built.permissions[0].permission.recipient).toBe(account);
    expect(built.permissions[0].permission.calls[0].recipientParam).toBe("recipient=account");
    expect(built.permissions[0].permission.maxUsesPerDay).toBeNull();
  });

  it("clamps slippage, uppercases input addresses and rejects bad inputs", () => {
    const base = { ...vectors.permission.input } as Record<string, unknown>;
    const upper = { ...base, account: "0x" + account.slice(2).toUpperCase(), agentKey: "0x" + agentKey.slice(2).toUpperCase(), allowedTokens: ["0x" + usdc.slice(2).toUpperCase(), usdc] };
    const permission = buildHirePermission(upper as never);
    expect(permission.account).toBe(account);
    expect(permission.agent).toBe(agentKey);
    expect(permission.allowedTokens).toEqual([usdc]);
    expect(buildHirePermission({ ...base, maxSlippageBps: 1 } as never).maxSlippageBps).toBe(10);
    expect(buildHirePermission({ ...base, maxSlippageBps: 9000 } as never).maxSlippageBps).toBe(500);
    expect(() => buildHirePermission({ ...base, account: "0x123" } as never)).toThrow(TypeError);
    expect(() => buildHirePermission({ ...base, allowedTokens: new Array(60).fill(usdc) } as never)).toThrow(TypeError);
    expect(() => buildHirePermission({ ...base, maxTradeUsdCents: 0 } as never)).toThrow(TypeError);
    expect(() => buildHirePermission({ ...base, maxDailyUsdCents: 1 } as never)).toThrow(TypeError);
    expect(() => buildHirePermissions({ ...vectors.permissions.input, agents: [] } as never)).toThrow(TypeError);
    expect(() =>
      buildHirePermissions({ ...vectors.permissions.input, agents: [{ agentKey }, { agentKey }] } as never)
    ).toThrow(TypeError);
  });

  it("requires minimum output from a reference quote with the user's max slippage", () => {
    expect(minimumOutForReference(1_000_000n, 100)).toBe(990_000n);
    expect(minimumOutForReference(1_000_000n, 500)).toBe(950_000n);
    expect(minimumOutForReference(0n, 100)).toBe(0n);
    expect(minimumOutSatisfies(1_000_000n, 990_000n, 100)).toBe(true);
    expect(minimumOutSatisfies(1_000_000n, 989_999n, 100)).toBe(false);
    expect(() => minimumOutForReference(-1n, 100)).toThrow(TypeError);
  });
});

describe("HireSwitch event verification", () => {
  it("verifies the frozen switch events and computes their hashes", () => {
    for (const item of Object.values(vectors.switchEvents as Record<string, { expected: Record<string, unknown> }>)) {
      const result = verifyHireSwitchEvent(item.expected, keys);
      expect(result).toEqual({ valid: true, reasons: [], schema: "valid8.hire-switch.v1", keyId: vectors.key.keyId });
      expect(computeHireSwitchEventHash(item.expected)).toMatch(/^[0-9a-f]{64}$/);
    }
    const event = vectors.switchEvents.switched.expected;
    expect(verifyHireSwitchEvent(event, [vectors.key.publicKeyBase64Url]).valid).toBe(true);
  });

  it("rejects tampered fields, swapped schema, wrong keys, extra fields and non-canonical values", () => {
    const event = vectors.switchEvents.switched.expected;
    expect(verifyHireSwitchEvent({ ...event, switchStatus: "not_required" }, keys).reasons).toContain("signature_invalid");
    expect(verifyHireSwitchEvent({ ...event, schema: "valid8.live-record.v1" }, keys).reasons).toContain("schema_mismatch");
    expect(verifyHireSwitchEvent({ ...event, extra: 1 }, keys).reasons).toContain("unknown_field");
    expect(verifyHireSwitchEvent({ ...event, wallet: account.toUpperCase() }, keys).reasons).toContain("wallet_malformed");
    expect(verifyHireSwitchEvent({ ...event, seq: 0 }, keys).reasons).toContain("seq_malformed");
    expect(verifyHireSwitchEvent({ ...event, reasons: ["NOT_A_REASON"] }, keys).reasons).toContain("reasons_malformed");
    const missing = { ...event };
    delete missing.hireId;
    expect(verifyHireSwitchEvent(missing, keys).reasons).toContain("missing_field");
    expect(verifyHireSwitchEvent({ ...event, at: 1.5 }, keys).reasons).toContain("non_canonical");
    expect(verifyHireSwitchEvent(event, [{ keyId: "v8clr_0000000000000000", publicKey: vectors.key.publicKeyBase64Url }]).reasons).toContain("key_id_mismatch");
    expect(verifyHireSwitchEvent(event, ["A".repeat(43)]).valid).toBe(false);
    expect(verifyHireSwitchEvent(null, keys).valid).toBe(false);
    expect(verifyHireSwitchEvent({ ...event, switchTxHash: "0x1234" }, keys).valid).toBe(false);
    expect(verifyHireSwitchEvent({ ...event, reasons: new Array(100).fill("LOSS_LIMIT") }, keys).valid).toBe(false);
  });
});

describe("Hire agent client", () => {
  it("signs assignments and limits requests with the agent key and headers", async () => {
    const { agent, calls } = fakeAgent();
    const assignments = await agent.getHireAssignments();
    expect(assignments.assignments).toHaveLength(1);
    const limits = await agent.getHireLimits({ account, hireId: "hire_aaaaaaaaaaaaaaaaaaaaaaaa" });
    expect(limits.ok).toBe(true);
    expect(calls[0].url).toBe("https://valid8tion.xyz/api/v1/hire/assignments");
    expect(calls[1].url).toContain("/api/v1/hire/limits?hireId=hire_aaaaaaaaaaaaaaaaaaaaaaaa&account=" + account);
    for (const call of calls) {
      expect(call.headers["x-valid8-agent"]).toBe(agentKey);
      expect(call.headers["x-valid8-timestamp"]).toBe(String(now));
      expect(call.headers["x-valid8-nonce"]).toBe("0123456789abcdef");
      expect(call.headers["x-valid8-signature"]).toMatch(/^0x/);
    }
    expect(hireAgentAuthMessage(agentKey.toUpperCase(), now, "0123456789abcdef", "assignments")).toBe(
      ["Valid8 Hire agent access", `Agent: ${agentKey}`, "Scope: assignments", `Timestamp: ${now}`, "Nonce: 0123456789abcdef"].join("\n")
    );
  });

  it("supports plain functions and validates options", async () => {
    const fetch = vi.fn(async () => new Response(JSON.stringify({ ok: true, assignments: [] }), { status: 200 }));
    const result = await getHireAssignments({
      agentKey,
      signMessage: () => "0x" + "cd".repeat(65),
      fetchImpl: fetch as unknown as typeof fetch,
      now: () => now,
      nonce: () => "fedcba9876543210",
    });
    expect(result.assignments).toEqual([]);
    const limits = await getHireLimits(
      { agentKey, signMessage: () => "0x" + "cd".repeat(65), fetchImpl: fetch as unknown as typeof fetch, now: () => now, nonce: () => "fedcba9876543210" },
      { hireId: "hire_aaaaaaaaaaaaaaaaaaaaaaaa" }
    );
    expect(limits.ok).toBe(true);
    expect(() => new HireAgentClient("0x123", () => "0x00")).toThrow(TypeError);
    expect(() => new HireAgentClient(agentKey, () => "0x00", { baseUrl: "http://insecure.example" })).toThrow(TypeError);
  });
});

describe("Hired trade permit guard", () => {
  it("signs a valid swap, appends the Builder Code suffix and submits the txHash", async () => {
    const { request, permit } = makePermit();
    const { agent } = fakeAgent();
    const { client, calls } = fakePermitClient(permit);
    const sign = vi.fn(async (context: SignContext & { transactions?: Array<Record<string, unknown>> }) => {
      expect(context.transactions?.[0]?.dataSuffix).toBe(HIRE_BUILDER_CODE_DATA_SUFFIX);
      expect(context.transactions?.[0]?.data).toBe("0x12345678");
      return { txHash: "0x" + "5".repeat(64) };
    });
    const result = await withHiredTradePermit(sign, {
      client,
      agent,
      account,
      request,
      mode: "enforce",
      keys,
      now,
      referenceOut: 3_000_000_000_000_000n,
      reader: { isActive: async () => true },
      stateReader: async () => state,
      buildTransactions: () => [{ to: router, data: "0x12345678" }],
      submitExecution: true,
    });
    expect(result.signed).toBe(true);
    expect(result.permit?.permitId).toBe(permit.permitId);
    expect(sign).toHaveBeenCalledTimes(1);
    expect(result.transactions[0].data).toBe("0x12345678");
    expect(result.transactions[0].dataSuffix).toBe(HIRE_BUILDER_CODE_DATA_SUFFIX);
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(calls.some((call) => call.url.includes("/execution"))).toBe(true);
  });

  it("refuses in enforce mode for inactive agent, inactive reader, bad recipient, missing minimum output and slippage", async () => {
    const { request, permit } = makePermit();
    const sign = vi.fn(async () => "0x" + "6".repeat(64));
    const { client } = fakePermitClient(permit);
    const inactiveAgent = fakeAgent([]).agent;
    await expect(withHiredTradePermit(sign, { client, agent: inactiveAgent, account, request, mode: "enforce", keys, now })).rejects.toMatchObject({ code: "INACTIVE_AGENT" });
    const activeAgent = fakeAgent().agent;
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request, mode: "enforce", keys, now, reader: { isActive: async () => false } })
    ).rejects.toMatchObject({ code: "INACTIVE_AGENT" });
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request: { ...request, recipient: account.replace("01", "09") }, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "HIRE_LIMIT", reasons: expect.arrayContaining(["RECIPIENT_MISMATCH"]) });
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request: { ...request, minBuyAmountRaw: "0" }, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "HIRE_LIMIT", reasons: expect.arrayContaining(["MIN_OUTPUT_REQUIRED"]) });
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request, mode: "enforce", keys, now, referenceOut: 4_000_000_000_000_000n, maxSlippageBps: 100 })
    ).rejects.toMatchObject({ code: "HIRE_LIMIT", reasons: expect.arrayContaining(["MIN_OUTPUT_REQUIRED"]) });
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request: { ...request, spender: "0x" + "1".repeat(40) }, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "HIRE_LIMIT", reasons: expect.arrayContaining(["SPENDER_NOT_ALLOWED"]) });
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request: { ...request, sellToken: "0x" + "2".repeat(40) }, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "HIRE_LIMIT", reasons: expect.arrayContaining(["TOKEN_NOT_ALLOWED"]) });
    expect(sign).not.toHaveBeenCalled();
  });

  it("refuses hold, unknown, mismatched intent, state change and verification failure in enforce mode", async () => {
    const sign = vi.fn(async () => "0x" + "7".repeat(64));
    const activeAgent = fakeAgent().agent;
    const hold = makePermit({ decision: "hold", reasons: ["GAP_EXCEEDED"] });
    const holdClient = fakePermitClient(hold.permit).client;
    await expect(
      withHiredTradePermit(sign, { client: holdClient, agent: activeAgent, account, request: hold.request, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "PERMIT_HOLD" });
    const unknown = makePermit({ decision: "unknown", reasons: ["FEED_MISSING"] });
    await expect(
      withHiredTradePermit(sign, { client: fakePermitClient(unknown.permit).client, agent: activeAgent, account, request: unknown.request, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "PERMIT_UNKNOWN" });
    const valid = makePermit();
    await expect(
      withHiredTradePermit(sign, { client: fakePermitClient(valid.permit).client, agent: activeAgent, account, request: { ...valid.request, sellAmountRaw: "999" }, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "VERIFICATION_FAILED", reasons: expect.arrayContaining(["INTENT_MISMATCH"]) });
    await expect(
      withHiredTradePermit(sign, { client: fakePermitClient(valid.permit).client, agent: activeAgent, account, request: valid.request, mode: "enforce", keys, now, stateReader: async () => ({ ...state, pausedFeatures: ["TRANSFER"] }) })
    ).rejects.toMatchObject({ code: "VERIFICATION_FAILED", reasons: expect.arrayContaining(["STATE_CHANGED"]) });
    await expect(
      withHiredTradePermit(sign, { client: fakePermitClient(valid.permit).client, agent: activeAgent, account, request: valid.request, mode: "enforce", keys: [{ keyId: vectors.key.keyId, publicKey: "A".repeat(43) }], now })
    ).rejects.toMatchObject({ code: "VERIFICATION_FAILED" });
    await expect(
      withHiredTradePermit(sign, { client: fakePermitClient(valid.permit).client, agent: activeAgent, account, request: valid.request, mode: "enforce", keys, now: now + 500 })
    ).rejects.toMatchObject({ code: "VERIFICATION_FAILED", reasons: expect.arrayContaining(["EXPIRED"]) });
    expect(sign).not.toHaveBeenCalled();
  });

  it("refuses in enforce mode on a network error and signs with a report in shadow mode", async () => {
    const sign = vi.fn(async () => "0x" + "8".repeat(64));
    const { request } = makePermit();
    const activeAgent = fakeAgent().agent;
    const failingFetch = vi.fn(async (input: RequestInfo | URL) => {
      if (String(input).includes("/api/v1/hire/assignments")) {
        return new Response(JSON.stringify({ ok: true, assignments: [assignment] }), { status: 200 });
      }
      return new Response(JSON.stringify({ error: "DOWN" }), { status: 503 });
    });
    const failingClient = new LiveRecordClient({ baseUrl: "https://valid8tion.xyz", fetchImpl: failingFetch as unknown as typeof fetch, retryDelayMs: 0 });
    await expect(
      withHiredTradePermit(sign, { client: failingClient, agent: activeAgent, account, request, mode: "enforce", keys, now })
    ).rejects.toMatchObject({ code: "NETWORK_ERROR" });
    expect(sign).not.toHaveBeenCalled();
    const hold = makePermit({ decision: "hold", reasons: ["GAP_EXCEEDED"] });
    const reports: unknown[] = [];
    const result = await withHiredTradePermit(sign, {
      client: fakePermitClient(hold.permit).client,
      agent: activeAgent,
      account,
      request: hold.request,
      mode: "shadow",
      keys,
      now,
      onReport: (report) => reports.push(report),
      submitExecution: false,
    });
    expect(result.signed).toBe(true);
    expect(reports.at(-1)).toMatchObject({ signed: true, decision: "hold", mode: "shadow" });
  });

  it("rejects invalid account, mode, keys and oversized transactions", async () => {
    const { request, permit } = makePermit();
    const sign = vi.fn(async () => "0x" + "9".repeat(64));
    const activeAgent = fakeAgent().agent;
    const client = fakePermitClient(permit).client;
    await expect(withHiredTradePermit(sign, { client, agent: activeAgent, account: "0x123", request, mode: "enforce", keys, now })).rejects.toThrow(TypeError);
    await expect(withHiredTradePermit(sign, { client, agent: activeAgent, account, request, mode: "other" as never, keys, now })).rejects.toThrow(TypeError);
    await expect(withHiredTradePermit(sign, { client, agent: activeAgent, account, request, mode: "enforce", keys: [], now })).rejects.toThrow(TypeError);
    await expect(
      withHiredTradePermit(sign, { client, agent: activeAgent, account, request, mode: "enforce", keys, now, buildTransactions: () => new Array(101).fill({ to: router }) })
    ).rejects.toThrow(TypeError);
    await expect(
      withHiredTradePermit(sign as never, { client, agent: activeAgent, account, request, mode: "enforce", keys, now, buildTransactions: () => [{ data: "0x" }] })
    ).rejects.toThrow(TypeError);
    expect(() => createHiredAsyncSigner(null as never)).toThrow(TypeError);
    expect(TradePermitGuardError).toBeTruthy();
  });
});

describe("Hire tier helper", () => {
  it("matches the site constants for token count and dollar ceiling", () => {
    for (const item of vectors.tiers.cases as Array<{ id: string; input: Parameters<typeof hireTierForHolder>[0]; expected: unknown }>) {
      expect(hireTierForHolder(item.input), item.id).toEqual(item.expected);
    }
    expect(tokensNeededForUsdCeiling(2500, 4000n)).toBe(6250n * 10n ** 18n);
    expect(tokensNeededForUsdCeiling(0, 4000n)).toBeNull();
    expect(tokensNeededForUsdCeiling(2500, 0n)).toBeNull();
  });

  it("returns free for missing balance and rejects malformed or oversized inputs", () => {
    expect(hireTierForHolder({ balanceRaw: "0" }).key).toBe("free");
    expect(() => hireTierForHolder({ balanceRaw: "-1" })).toThrow(TypeError);
    expect(() => hireTierForHolder({ balanceRaw: "1".repeat(100) })).toThrow(TypeError);
    expect(() => hireTierForHolder({ balanceRaw: (10_000n * 10n ** 18n).toString(), priceUsdMicros: "1".repeat(100) })).toThrow(TypeError);
    expect(() => hireTierForHolder({ balanceRaw: (10_000n * 10n ** 18n).toString(), minBalanceRaw: "1.5" })).toThrow(TypeError);
  });
});
