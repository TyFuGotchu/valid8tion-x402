import { describe, expect, it, vi } from "vitest";
import {
  withValid8Guard,
  type LiabilityArtifact,
  type Valid8GuardDecisionResult,
} from "./index.js";

const PAY_TO = "0xB303c98412fDE07780D574BFcbB8Be650745D8c7";
const RESOURCE = "https://api.seller.example/paid";
const TARGET_URL = "https://api.seller.example/paid";

function artifact(
  decision: "ALLOW" | "HOLD" | "DENY",
  overrides: Partial<LiabilityArtifact> = {},
): LiabilityArtifact {
  return {
    schemaVersion: "valid8.liability.v1",
    artifactId: `v8liab_${decision.toLowerCase()}_test`,
    issuedAt: "2026-12-28T20:00:00.000Z",
    issuedAtUnix: 1_800_000_000,
    expiresAt: "2026-12-28T20:05:00.000Z",
    expiresAtUnix: 1_800_000_300,
    issuer: "https://valid8tion.xyz",
    keyId: "v8clr_test_key",
    decision,
    reasonCodes:
      decision === "ALLOW" ? ["not_detected"] : decision === "HOLD" ? ["screening_unavailable"] : ["sanctions_match"],
    intent: {
      resource: RESOURCE,
      network: "eip155:8453",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      payTo: PAY_TO,
      maxAmount: "5000",
    },
    policyVersion: "sha256:" + "a".repeat(64),
    evidenceDigest: `sha256:${"b".repeat(64)}`,
    signature: "c2lnbmF0dXJl",
    ...overrides,
  };
}

function valid8Response(decision: "ALLOW" | "HOLD" | "DENY") {
  return new Response(
    JSON.stringify({
      ok: true,
      liabilityArtifact: artifact(decision),
      onchainPass: decision === "ALLOW" ? { signer: "0xabc", chainId: 8453 } : null,
      receiptHash: `0x${"1".repeat(64)}`,
      authorization: { category: "authorization", decision: decision.toLowerCase() },
    }),
    { status: 201, headers: { "content-type": "application/json" } },
  );
}

describe("withValid8Guard shadow mode", () => {
  it("runs Valid8 non-blocking and delivers the full artifact on DENY", async () => {
    let captured: { url: string; headers: Record<string, string>; body: Record<string, unknown> } | null = null;
    const valid8Fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      captured = {
        url: String(input),
        headers: (init?.headers ?? {}) as Record<string, string>,
        body: JSON.parse(String(init?.body)),
      };
      return valid8Response("DENY");
    }) as typeof fetch;

    let decidedResolve!: (result: Valid8GuardDecisionResult) => void;
    const decided = new Promise<Valid8GuardDecisionResult>((resolve) => {
      decidedResolve = resolve;
    });
    const underlying = vi.fn(async () => new Response("paid", { status: 200 }));
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "shadow",
      apiKey: "v8_live_test",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      network: "eip155:8453",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      onchainPass: {
        enabled: true,
        verifyingContract: "0x0000000000000000000000000000000000007579",
        account: "0x000000000000000000000000000000000000a11c",
        nonce: "42",
      },
      fetch: valid8Fetch,
      onDecision: (result) => decidedResolve(result),
    });

    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("paid");
    expect(underlying).toHaveBeenCalledTimes(1);

    const result = await decided;
    expect(result.decision).toBe("DENY");
    expect(result.blocked).toBe(false);
    expect(result.liabilityArtifact).toEqual(artifact("DENY"));
    expect(result.liabilityArtifact?.reasonCodes).toEqual(["sanctions_match"]);
    expect(result.onchainPass).toBeNull();
    expect(result.receiptHash).toBe(`0x${"1".repeat(64)}`);

    expect(captured!.url).toBe("https://quicksilveralgo.com/api/x402/authorize-intent");
    expect(captured!.headers["X-Valid8-Key"]).toBe("v8_live_test");
    expect(captured!.body).toMatchObject({
      expectedHost: "api.seller.example",
      resource: RESOURCE,
      payTo: PAY_TO,
      maxAmount: "5000",
      network: "eip155:8453",
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      onchainPass: {
        enabled: true,
        verifyingContract: "0x0000000000000000000000000000000000007579",
        account: "0x000000000000000000000000000000000000a11c",
        nonce: "42",
      },
    });
  });

  it("still lets the underlying request succeed when Valid8 times out, and fires onDecision", async () => {
    const valid8Fetch = (() => new Promise<Response>(() => {})) as typeof fetch;
    let decidedResolve!: (result: Valid8GuardDecisionResult) => void;
    const decided = new Promise<Valid8GuardDecisionResult>((resolve) => {
      decidedResolve = resolve;
    });
    const underlying = vi.fn(async () => new Response("paid-after-timeout", { status: 200 }));
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "shadow",
      terms: { expectedHost: "api.seller.example", resource: RESOURCE, payTo: PAY_TO, maxAmount: "5000" },
      timeoutMs: 25,
      fetch: valid8Fetch,
      onDecision: (result) => decidedResolve(result),
    });

    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("paid-after-timeout");
    expect(underlying).toHaveBeenCalledTimes(1);

    const result = await decided;
    expect(result).toMatchObject({
      decision: "UNAVAILABLE",
      liabilityArtifact: null,
      unavailable: true,
      blocked: false,
      error: "valid8_timeout",
    });
  });
});

describe("withValid8Guard enforce mode", () => {
  it("blocks execution on DENY before the underlying request runs", async () => {
    const valid8Fetch = vi.fn(async () => valid8Response("DENY")) as unknown as typeof fetch;
    const underlying = vi.fn(async () => new Response("should-not-run", { status: 200 }));
    const decisions: Valid8GuardDecisionResult[] = [];
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: valid8Fetch,
      onDecision: (result) => {
        decisions.push(result);
      },
    });

    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(403);
    expect(response.headers.get("x-valid8-decision")).toBe("DENY");
    expect(await response.json()).toMatchObject({
      error: "valid8_guard_blocked",
      decision: "DENY",
      reasonCodes: ["sanctions_match"],
      artifactId: "v8liab_deny_test",
    });
    expect(underlying).not.toHaveBeenCalled();
    expect(decisions).toHaveLength(1);
    expect(decisions[0].decision).toBe("DENY");
    expect(decisions[0].blocked).toBe(false);
    expect(decisions[0].liabilityArtifact).toEqual(artifact("DENY"));
    expect(valid8Fetch).toHaveBeenCalledTimes(1);
  });

  it("blocks execution on HOLD", async () => {
    const valid8Fetch = vi.fn(async () => valid8Response("HOLD")) as unknown as typeof fetch;
    const underlying = vi.fn(async () => new Response("should-not-run", { status: 200 }));
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: valid8Fetch,
    });
    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(403);
    expect(response.headers.get("x-valid8-decision")).toBe("HOLD");
    expect(underlying).not.toHaveBeenCalled();
  });

  it("allows ALLOW and preserves the underlying response", async () => {
    const valid8Fetch = vi.fn(async () => valid8Response("ALLOW")) as unknown as typeof fetch;
    const underlying = vi.fn(
      async (_input: RequestInfo | URL, init?: RequestInit) =>
        new Response(init?.body ? String(init.body) : "paid", { status: 201 }),
    );
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: valid8Fetch,
    });
    const response = await guarded(TARGET_URL, { method: "POST", body: "order-1" });
    expect(response.status).toBe(201);
    expect(await response.text()).toBe("order-1");
    expect(underlying).toHaveBeenCalledTimes(1);
  });

  it("fails closed on timeout by default and can explicitly allow via onUnavailable", async () => {
    const hangingFetch = (() => new Promise<Response>(() => {})) as typeof fetch;
    const blockUnderlying = vi.fn(async () => new Response("should-not-run", { status: 200 }));
    const decisions: Valid8GuardDecisionResult[] = [];
    const blocking = withValid8Guard(blockUnderlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      timeoutMs: 20,
      fetch: hangingFetch,
      onDecision: (result) => {
        decisions.push(result);
      },
    });
    const blocked = await blocking(TARGET_URL);
    expect(blocked.status).toBe(503);
    expect(blocked.headers.get("x-valid8-decision")).toBe("UNAVAILABLE");
    expect(await blocked.json()).toMatchObject({
      error: "valid8_guard_unavailable",
      decision: "UNAVAILABLE",
    });
    expect(blockUnderlying).not.toHaveBeenCalled();
    expect(decisions[0]).toMatchObject({ decision: "UNAVAILABLE", unavailable: true, error: "valid8_timeout" });

    const allowUnderlying = vi.fn(async () => new Response("allowed", { status: 200 }));
    const allowing = withValid8Guard(allowUnderlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      timeoutMs: 20,
      onUnavailable: "allow",
      fetch: hangingFetch,
    });
    const allowed = await allowing(TARGET_URL);
    expect(allowed.status).toBe(200);
    expect(await allowed.text()).toBe("allowed");
    expect(allowUnderlying).toHaveBeenCalledTimes(1);
  });

  it("blocks when Valid8 returns an HTTP error or missing artifact", async () => {
    const failingFetch = (async () => new Response("down", { status: 503 })) as typeof fetch;
    const underlying = vi.fn(async () => new Response("should-not-run", { status: 200 }));
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: failingFetch,
    });
    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(503);
    expect(underlying).not.toHaveBeenCalled();

    const missingArtifactFetch = (async () =>
      new Response(JSON.stringify({ ok: true }), {
        status: 201,
        headers: { "content-type": "application/json" },
      })) as typeof fetch;
    const missing = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: missingArtifactFetch,
    });
    expect((await missing(TARGET_URL)).status).toBe(503);
    expect(underlying).not.toHaveBeenCalled();
  });

  it("ignores observer errors so the underlying request still completes", async () => {
    const valid8Fetch = (async () => valid8Response("ALLOW")) as typeof fetch;
    const underlying = vi.fn(async () => new Response("ok", { status: 200 }));
    const guarded = withValid8Guard(underlying as unknown as typeof fetch, {
      mode: "enforce",
      expectedHost: "api.seller.example",
      payTo: PAY_TO,
      maxAmount: "5000",
      fetch: valid8Fetch,
      onDecision: () => {
        throw new Error("observer failure");
      },
    });
    const response = await guarded(TARGET_URL);
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
    expect(underlying).toHaveBeenCalledTimes(1);
  });
});
