import { describe, expect, it } from "vitest";
import { withValid8 } from "./payment-hook.js";

function fakeClient() {
  let hook: ((context: unknown) => Promise<void | { abort: true; reason: string }>) | null = null;
  const client = {
    onBeforePaymentCreation(next: (context: unknown) => Promise<void | { abort: true; reason: string }>) {
      hook = next;
      return client;
    },
  };
  return { client, run: (context: unknown) => hook!(context) };
}

const HEALTHY_FETCH = (async (url: string) => {
  if (String(url).includes("/health")) {
    return new Response(JSON.stringify({ agentId: "123", score: 92, status: "Healthy" }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  }
  return new Response("{}", { status: 404 });
}) as unknown as typeof fetch;

const FAILING_FETCH = (async () => {
  throw new Error("offline");
}) as unknown as typeof fetch;

const context = {
  selectedRequirements: {
    resource: "https://seller.example/api/paid",
    payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
    network: "eip155:8453",
    agentId: "123",
  },
  paymentRequired: { accepts: [] },
};

describe("withValid8 before-payment hook", () => {
  it("registers a hook and allows a healthy agent", async () => {
    const { client, run } = fakeClient();
    const wrapped = withValid8(client, { fetch: HEALTHY_FETCH, cacheTtlMs: 0, agentId: 123 });
    const result = await run(context);
    expect(result).toBeUndefined();
    expect(wrapped.lastDecision()?.allowed).toBe(true);
    expect(wrapped.lastDecision()?.abort).toBe(false);
  });

  it("defaults to fail-open informational mode and aborts in fail-closed mode", async () => {
    const open = fakeClient();
    const openWrapped = withValid8(open.client, { fetch: FAILING_FETCH, cacheTtlMs: 0, agentId: 123 });
    const openResult = await open.run(context);
    expect(openResult).toBeUndefined();
    expect(openWrapped.lastDecision()?.mode).toBe("fail_open");
    expect(openWrapped.lastDecision()?.abort).toBe(false);

    const closed = fakeClient();
    const closedWrapped = withValid8(closed.client, {
      fetch: FAILING_FETCH,
      cacheTtlMs: 0,
      agentId: 123,
      failClosed: true,
    });
    const closedResult = await closed.run(context);
    expect(closedResult).toEqual({ abort: true, reason: "valid8_health_unavailable" });
    expect(closedWrapped.lastDecision()?.mode).toBe("fail_closed");
    expect(closedWrapped.lastDecision()?.abort).toBe(true);
  });

  it("aborts in fail-closed mode when the payTo does not match the registered agent wallet", async () => {
    const mismatchFetch = (async (url: string) => {
      if (String(url).includes("/health")) {
        return new Response(
          JSON.stringify({
            agentId: "123",
            score: 90,
            status: "Healthy",
            agentWallet: "0x00000000000000000000000000000000000000aa",
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("{}", { status: 404 });
    }) as unknown as typeof fetch;
    const { client, run } = fakeClient();
    withValid8(client, { fetch: mismatchFetch, cacheTtlMs: 0, agentId: 123, failClosed: true });
    const result = await run(context);
    expect(result).toEqual({ abort: true, reason: "valid8_pay_to_mismatch" });
  });
});
