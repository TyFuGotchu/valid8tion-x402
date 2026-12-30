import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  attachFacilitatorReceiptVerifier,
  createFacilitatorReceiptVerifier,
  verifyFacilitatorReceipt,
  type PrecheckGateOptions,
} from "./index.js";

type AnyRecord = Record<string, any>;
const fixture = JSON.parse(
  readFileSync(new URL("../test-fixtures/precheck-gate/vectors.json", import.meta.url), "utf8")
) as AnyRecord;

function optionsFor(index: number): PrecheckGateOptions {
  const cfg = fixture.cases[index].gate as AnyRecord;
  return {
    mode: cfg.mode ?? "enforce",
    jwks: fixture.jwks,
    policyObject: cfg.policyObject ?? fixture.policyObject,
    publicSuffixes: fixture.publicSuffixes,
    now: () => cfg.now,
    requestedUrl: cfg.requestedUrl,
    ...(cfg.acceptedKeys !== undefined ? { acceptedKeys: cfg.acceptedKeys } : {}),
  } as PrecheckGateOptions;
}

describe("facilitator receipt verifier", () => {
  it("verifies a bound receipt and blocks a missing receipt", async () => {
    const bound = fixture.cases[0].context as AnyRecord;
    const missing = fixture.cases[5].context as AnyRecord;
    const verifier = createFacilitatorReceiptVerifier(optionsFor(0));
    const allowed = await verifier.verify(bound);
    expect(allowed.allowed).toBe(true);
    expect(allowed.code).toBe("BOUND");
    const blockedVerifier = createFacilitatorReceiptVerifier(optionsFor(5));
    const blocked = await blockedVerifier.verify(missing);
    expect(blocked.allowed).toBe(false);
    expect(blocked.code).toBe("MISSING_RECEIPT");
  });

  it("verifies a single context directly", async () => {
    const result = await verifyFacilitatorReceipt(fixture.cases[0].context, optionsFor(0));
    expect(result.allowed).toBe(true);
    expect(result.code).toBe("BOUND");
  });

  it("treats a non-finite pre-settlement clock as upper-bound only", async () => {
    const context = fixture.cases[0].context as AnyRecord;
    const negative = await verifyFacilitatorReceipt(context, {
      ...optionsFor(0),
      now: () => Number.NEGATIVE_INFINITY,
    });
    expect(negative).toMatchObject({ allowed: true, blocked: false, code: "BOUND" });
    const positive = await verifyFacilitatorReceipt(context, {
      ...optionsFor(0),
      now: () => Number.POSITIVE_INFINITY,
    });
    expect(positive).toMatchObject({
      allowed: false,
      blocked: true,
      code: "OUTSIDE_RECEIPT_WINDOW",
    });
  });

  it("never throws on hostile context or option getters", async () => {
    const hostileContext = {
      get paymentPayload(): unknown {
        throw new Error("hostile getter");
      },
    };
    const hostileOptions = Object.defineProperty({}, "mode", {
      enumerable: true,
      get() {
        throw new Error("hostile options");
      },
    }) as PrecheckGateOptions;
    const result = await verifyFacilitatorReceipt(hostileContext, hostileOptions);
    expect(result.allowed).toBe(false);
    expect(result.blocked).toBe(true);
    expect(result.code).toBe("GATE_ERROR");
  });

  it("attaches receipt hooks to an x402 facilitator", async () => {
    let extensionKey: string | undefined;
    const hooks: Record<string, Function> = {};
    const facilitator = {
      registerExtension(extension: { key: string }) {
        extensionKey = extension.key;
      },
      onBeforeVerify(hook: Function) {
        hooks.beforeVerify = hook;
      },
      onBeforeSettle(hook: Function) {
        hooks.beforeSettle = hook;
      },
    };
    const attached = attachFacilitatorReceiptVerifier(facilitator, optionsFor(0));
    expect(extensionKey).toBe("precheck");
    expect(typeof hooks.beforeVerify).toBe("function");
    expect(typeof hooks.beforeSettle).toBe("function");
    expect(attached.valid8ReceiptVerifier).toBeDefined();
    const result = await hooks.beforeVerify(fixture.cases[0].context);
    expect(result).toBeUndefined();
    const blocked = await hooks.beforeSettle(fixture.cases[5].context);
    expect(blocked).toMatchObject({ abort: true, reason: "MISSING_RECEIPT" });
  });
});
