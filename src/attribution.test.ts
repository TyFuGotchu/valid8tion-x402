import { describe, expect, it } from "vitest";
import {
  VALID8_INTEGRATOR_HEADER,
  integratorHeaders,
  normalizeIntegrator,
  withIntegratorHeader,
} from "./index.js";

describe("integrator attribution", () => {
  it("uses the X-Valid8-Integrator header name", () => {
    expect(VALID8_INTEGRATOR_HEADER).toBe("X-Valid8-Integrator");
  });

  it("normalizes valid ids and rejects invalid values", () => {
    expect(normalizeIntegrator("  acme-agent  ")).toBe("acme-agent");
    expect(normalizeIntegrator("")).toBe(null);
    expect(normalizeIntegrator("bad\nvalue")).toBe(null);
    expect(normalizeIntegrator("x".repeat(129))).toBe(null);
    expect(normalizeIntegrator(42)).toBe(null);
  });

  it("builds and merges headers", () => {
    expect(integratorHeaders("acme")).toEqual({ "X-Valid8-Integrator": "acme" });
    expect(integratorHeaders(undefined)).toEqual({});
    expect(withIntegratorHeader({ accept: "application/json" }, "acme")).toEqual({
      accept: "application/json",
      "X-Valid8-Integrator": "acme",
    });
  });

  it("rejects header injection, oversized values and prototype pollution", () => {
    expect(integratorHeaders("acme\r\nX-Injected: 1")).toEqual({});
    expect(integratorHeaders("acme\u0000")).toEqual({});
    expect(integratorHeaders("a".repeat(129))).toEqual({});
    const hostile = JSON.parse('{"__proto__":{"polluted":true},"accept":"application/json"}');
    const merged = withIntegratorHeader(hostile, "acme");
    expect(({} as any).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(merged, "__proto__")).toBe(true);
    expect(merged["X-Valid8-Integrator"]).toBe("acme");
  });
});
