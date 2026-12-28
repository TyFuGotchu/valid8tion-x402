import { describe, expect, it, vi } from "vitest";
import {
  attachValid8ToFacilitator,
  createFacilitatorCircuitBreaker,
  createX402FacilitatorHooks,
  type Valid8FacilitatorHookDecision,
  type X402FacilitatorHookContext,
  type X402FacilitatorHookFn,
} from "./index";

const BASE = "https://quicksilveralgo.com";
const SELLER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function context(agentId = "42"): X402FacilitatorHookContext {
  return {
    requirements: {
      payTo: SELLER,
      network: "eip155:8453",
      resource: `https://seller.example/agents/${agentId}/paid`,
      agentId,
    },
    paymentPayload: { x402Version: 2 },
  };
}

describe("valid8tion-x402 @x402/core facilitator hooks", () => {
  it("fails open on timeout by default and never stalls the hot path", async () => {
    const hang = vi.fn(() => new Promise<Response>(() => {})) as unknown as typeof fetch;
    const hooks = createX402FacilitatorHooks({ fetch: hang, timeoutMs: 20 });
    expect(hooks.failOpen).toBe(true);
    expect(hooks.timeoutMs).toBe(20);
    expect(hooks.cacheTtlMs).toBe(60_000);

    const started = Date.now();
    const decision = await hooks.onBeforeSettle(context());
    const elapsed = Date.now() - started;
    expect(decision).toBeUndefined();
    expect(elapsed).toBeLessThan(500);
  });

  it("returns a timeout decision from the breaker with AbortController bounded lookups", async () => {
    const hang = vi.fn(() => new Promise<Response>(() => {})) as unknown as typeof fetch;
    const breaker = createFacilitatorCircuitBreaker({
      fetch: hang,
      timeoutMs: 20,
      failOpen: true,
      cacheTtlMs: 0,
    });
    const result = await breaker.checkBeforeSettle({ agentId: 42, payTo: SELLER });
    expect(result).toMatchObject({ allowed: true, reason: "timeout", cached: false });
  });

  it("serves the 60s in-memory cache hit for repeated lookups", async () => {
    let calls = 0;
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = String(input);
      calls += 1;
      if (url === `${BASE}/api/v1/agents/42/health`) {
        return jsonResponse({
          agentId: 42,
          score: 92,
          status: "Healthy",
          agentWallet: SELLER,
        });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;
    const decisions: Valid8FacilitatorHookDecision[] = [];
    const hooks = createX402FacilitatorHooks({
      fetch: fetchImpl,
      onDecision: (decision) => decisions.push(decision),
    });

    expect(await hooks.onBeforeSettle(context())).toBeUndefined();
    expect(await hooks.onBeforeVerify(context())).toBeUndefined();
    expect(calls).toBe(1);
    expect(decisions).toHaveLength(2);
    expect(decisions[0]).toMatchObject({
      hook: "beforeSettle",
      mode: "enforce",
      allowed: true,
      cached: false,
      payTo: SELLER,
      resource: "https://seller.example/agents/42/paid",
    });
    expect(decisions[1]).toMatchObject({ hook: "beforeVerify", allowed: true, cached: true });
  });

  it("shadows without blocking, then blocks verified denials in enforce mode", async () => {
    const fetchImpl = (async () =>
      jsonResponse({
        agentId: 42,
        score: 90,
        status: "Offline",
        agentWallet: SELLER,
      })) as unknown as typeof fetch;

    const shadowDecisions: Valid8FacilitatorHookDecision[] = [];
    const shadow = createX402FacilitatorHooks({
      fetch: fetchImpl,
      mode: "shadow",
      cacheTtlMs: 0,
      onDecision: (decision) => shadowDecisions.push(decision),
    });
    expect(await shadow.onBeforeSettle(context())).toBeUndefined();
    expect(shadowDecisions[0]).toMatchObject({
      allowed: false,
      reason: "status_blocked",
      mode: "shadow",
      blocked: false,
    });

    const enforceDecisions: Valid8FacilitatorHookDecision[] = [];
    const enforce = createX402FacilitatorHooks({
      fetch: fetchImpl,
      mode: "enforce",
      cacheTtlMs: 0,
      onDecision: (decision) => enforceDecisions.push(decision),
    });
    const blocked = await enforce.onBeforeVerify(context());
    expect(blocked).toMatchObject({ abort: true, reason: "status_blocked" });
    expect(enforceDecisions[0]).toMatchObject({
      allowed: false,
      mode: "enforce",
      blocked: true,
    });
  });

  it("attaches onBeforeVerify and onBeforeSettle to an @x402/core x402Facilitator", async () => {
    const registered: { verify?: X402FacilitatorHookFn; settle?: X402FacilitatorHookFn } = {};
    const facilitator = {
      onBeforeVerify(fn: X402FacilitatorHookFn) {
        registered.verify = fn;
        return this;
      },
      onBeforeSettle(fn: X402FacilitatorHookFn) {
        registered.settle = fn;
        return this;
      },
    };
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === `${BASE}/api/v1/agents/42/health`) {
        return jsonResponse({
          agentId: 42,
          score: 15,
          status: "Healthy",
          agentWallet: SELLER,
        });
      }
      throw new Error(`Unexpected fetch ${url}`);
    }) as unknown as typeof fetch;

    const attached = attachValid8ToFacilitator(facilitator, {
      fetch: fetchImpl,
      cacheTtlMs: 0,
    });
    expect(attached).toBe(facilitator);
    expect(attached.valid8Hooks.mode).toBe("enforce");
    expect(registered.verify).toBeTypeOf("function");
    expect(registered.settle).toBeTypeOf("function");

    // @x402/core uses paymentRequirements / payload names on some hook contexts.
    const ctx: X402FacilitatorHookContext = {
      paymentRequirements: {
        payTo: SELLER,
        network: "eip155:8453",
        resource: "https://seller.example/agents/42/paid",
        agentId: "42",
      },
      payload: {},
    };
    expect(await registered.verify(ctx)).toMatchObject({ abort: true, reason: "health_below_minimum" });
    expect(await registered.settle(ctx)).toMatchObject({ abort: true, reason: "health_below_minimum" });
  });

  it("passes X-Valid8-Key and X-Valid8-Wallet headers through cached lookups", async () => {
    const seen: Record<string, string>[] = [];
    const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ ...(init?.headers as Record<string, string>) });
      return jsonResponse({
        agentId: 42,
        score: 92,
        status: "Healthy",
        agentWallet: SELLER,
      });
    }) as unknown as typeof fetch;
    const hooks = createX402FacilitatorHooks({
      fetch: fetchImpl,
      apiKey: "v8_test_key",
      wallet: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
      cacheTtlMs: 0,
    });
    await hooks.onBeforeSettle(context());
    expect(seen[0]).toMatchObject({
      "x-valid8-key": "v8_test_key",
      "x-valid8-wallet": "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
    });
  });
});
