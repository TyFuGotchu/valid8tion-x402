import { describe, expect, it } from "vitest";
import {
  BASE_BLOCK_TIME_SECONDS,
  DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS,
  checkAuthorizationWindowBeforeSigning,
} from "./index.js";

describe("checkAuthorizationWindowBeforeSigning", () => {
  it("defaults to one Base block time of 2 seconds", () => {
    expect(BASE_BLOCK_TIME_SECONDS).toBe(2);
    expect(DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS).toBe(2);
    expect(checkAuthorizationWindowBeforeSigning({ now: 100, validBefore: 103 })).toBe(true);
    expect(checkAuthorizationWindowBeforeSigning({ now: 100, validBefore: 102 })).toBe(false);
  });

  it("denies equality and allows one second earlier", () => {
    expect(
      checkAuthorizationWindowBeforeSigning({
        now: 1000,
        expectedSettlementLatency: 12,
        validBefore: 1012,
      })
    ).toBe(false);
    expect(
      checkAuthorizationWindowBeforeSigning({
        now: 1000,
        expectedSettlementLatency: 12,
        validBefore: 1013,
      })
    ).toBe(true);
  });

  it("raises latency below the minimum to one block time", () => {
    for (const latency of [0, 1]) {
      expect(
        checkAuthorizationWindowBeforeSigning({
          now: 100,
          expectedSettlementLatency: latency,
          validBefore: 102,
        })
      ).toBe(false);
      expect(
        checkAuthorizationWindowBeforeSigning({
          now: 100,
          expectedSettlementLatency: latency,
          validBefore: 103,
        })
      ).toBe(true);
    }
  });

  it("returns false for missing, malformed, negative, fractional and non-finite inputs", () => {
    const good = { now: 1000, expectedSettlementLatency: 12, validBefore: 1013 };
    for (const input of [null, undefined, {}, [], "x", 1, true]) {
      expect(checkAuthorizationWindowBeforeSigning(input as never)).toBe(false);
    }
    for (const bad of [
      undefined,
      null,
      "1000",
      1000.5,
      -1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      true,
      [],
      {},
    ]) {
      expect(checkAuthorizationWindowBeforeSigning({ ...good, now: bad } as never)).toBe(false);
      expect(checkAuthorizationWindowBeforeSigning({ ...good, validBefore: bad } as never)).toBe(false);
    }
    for (const badLatency of [
      null,
      "12",
      12.5,
      -1,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      true,
      [],
      {},
    ]) {
      expect(
        checkAuthorizationWindowBeforeSigning({ ...good, expectedSettlementLatency: badLatency } as never)
      ).toBe(false);
    }
  });

  it("returns false for throwing getters", () => {
    const input = {};
    Object.defineProperty(input, "now", {
      get() {
        throw new Error("boom");
      },
    });
    expect(checkAuthorizationWindowBeforeSigning(input as never)).toBe(false);
  });
});
