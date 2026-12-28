import { describe, expect, it, vi } from "vitest";
import { createValid8FacilitatorAdapter, wrapFacilitatorSettle } from "./facilitator.js";
import { withValid8Policy, type PolicyVeaRequest } from "./policy.js";

const WALLET = "0x0000000000000000000000000000000000000010";
const TARGET = "0x0000000000000000000000000000000000000020";
const TOKEN = "0x0000000000000000000000000000000000000030";
const ONE32 = `0x${"1".repeat(64)}`;
const TWO32 = `0x${"2".repeat(64)}`;

const request: PolicyVeaRequest = {
  action: "transfer",
  account: WALLET,
  agent: WALLET,
  target: TARGET,
  token: TOKEN,
  calldataHash: ONE32,
  policyHash: TWO32,
  evidenceRoot: ONE32,
  maxAmount: "1000",
  operationId: ONE32,
};

describe("facilitator adapter", () => {
  it("times out verify and fails closed by default", async () => {
    const breaker = {
      checkBeforeSettle: () => new Promise<never>(() => {}),
      clearCache: () => {},
    };
    const adapter = createValid8FacilitatorAdapter({ settle: async () => ({}) }, { breaker, timeouts: { verifyMs: 5 } });
    const result = await adapter.verify({ agentId: "1238436", payTo: WALLET });
    expect(result.timedOut).toBe(true);
    expect(result.allowed).toBe(false);
    expect(result.reason).toBe("timeout");
  });

  it("fails open when configured and returns a short-TTL signed attestation from beforeSettle", async () => {
    const breaker = {
      checkBeforeSettle: () => new Promise<never>(() => {}),
      clearCache: () => {},
    };
    const adapter = createValid8FacilitatorAdapter(
      { settle: async () => ({}) },
      {
        breaker,
        failOpen: true,
        timeouts: { beforeSettleMs: 5 },
        now: () => 1_800_000_000_000,
        attestationSigner: {
          address: "0x0000000000000000000000000000000000000099",
          signMessage: async ({ message }) => (message ? "0xsigned" : "0xsigned"),
        },
      }
    );
    const result = await adapter.beforeSettle({ agentId: "1238436", payTo: WALLET });
    expect(result.allowed).toBe(true);
    expect(result.timedOut).toBe(true);
    expect(result.attestation.signed).toBe(true);
    expect(result.attestation.signer).toBe("0x0000000000000000000000000000000000000099");
    const ttl = Date.parse(result.attestation.expiresAt) - Date.parse(result.attestation.checkedAt);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(300_000);
  });

  it("records settlement and delivery separately and exposes methods through wrapFacilitatorSettle", async () => {
    const breaker = {
      checkBeforeSettle: async () => ({ allowed: true, reason: "ok", checkedAt: "2026-01-01T00:00:00.000Z", cached: false }),
      clearCache: () => {},
    };
    const wrapped = wrapFacilitatorSettle({ settle: async () => ({ success: true }) }, { breaker });
    expect(typeof wrapped.verify).toBe("function");
    expect(typeof wrapped.beforeSettle).toBe("function");
    expect(typeof wrapped.recordSettlement).toBe("function");
    expect(typeof wrapped.recordDelivery).toBe("function");
    const settled = await wrapped.recordSettlement({ paymentReference: TWO32 });
    const delivered = await wrapped.recordDelivery({ paymentReference: TWO32, deliveryHash: ONE32 });
    expect(settled.recorded).toBe(true);
    expect(delivered.recorded).toBe(true);
    expect(settled.id).not.toBe(delivered.id);
  });
});

describe("withValid8Policy", () => {
  it("requests a VEA before transfer, approve, swap, and x402 actions and refuses a required deny", async () => {
    for (const action of ["transfer", "approve", "swap", "x402"] as const) {
      const requestVea = vi.fn(async () => ({ authorization: { ok: true }, signature: "0xsig" }));
      const verifyVea = vi.fn(async () => ({ valid: true }));
      const wrapper = withValid8Policy({
        wallet: { address: WALLET },
        policy: { required: true, policyHash: TWO32 },
        provider: { requestVea, verifyVea },
      });
      const result = await wrapper.authorize({ ...request, action });
      expect(result.allowed).toBe(true);
      expect(requestVea).toHaveBeenCalledTimes(1);
      expect(verifyVea).toHaveBeenCalledTimes(1);
    }

    const requiredDenied = withValid8Policy({
      wallet: { address: WALLET },
      policy: {
        required: true,
        policyHash: TWO32,
        check: async () => ({ allow: false, reason: "cap_exceeded" }),
      },
    });
    await expect(requiredDenied.run(request, async () => "signed")).rejects.toThrow("valid8_policy_refused:cap_exceeded");
  });

  it("refuses a required verification failure and fails open for informational unavailability", async () => {
    const verificationFailed = withValid8Policy({
      wallet: { address: WALLET },
      policy: { required: true, policyHash: TWO32 },
      provider: {
        requestVea: async () => ({ authorization: {}, signature: "0xsig" }),
        verifyVea: async () => ({ valid: false, reason: "expired" }),
      },
    });
    await expect(verificationFailed.run(request, async () => "signed")).rejects.toThrow("valid8_policy_refused:expired");

    const informational = withValid8Policy({
      wallet: { address: WALLET },
      policy: { required: false, policyHash: TWO32 },
    });
    const decision = await informational.authorize(request);
    expect(decision.allowed).toBe(true);
    expect(decision.enforced).toBe(false);
  });
});
