import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  BASE_BUILDER_CODE,
  BASE_BUILDER_CODE_DATA_SUFFIX,
  appendBuilderCodeIdempotent,
  countBuilderCodeSuffix,
  getBuilderCodeCapabilities,
} from "../zerodev-kernel-hook/lib/builderCode.js";
import { runDemo, evaluateSessionPolicy } from "./demo.js";

describe("zerodev receipt demo (offline)", () => {
  it("accepts one Mode 1 receipt and blocks several transfers with Builder Code on every record", async () => {
    const report = await runDemo();
    expect(report.accepted.allowed).toBe(true);
    expect(report.accepted.result).toBe("BOUND");
    expect(report.accepted.transactions.length).toBe(2);
    expect(report.accepted.pass).toBeDefined();
    for (const transaction of report.accepted.transactions) {
      expect(transaction.builderCode).toBe(BASE_BUILDER_CODE);
      expect(transaction.dataSuffix).toBe(BASE_BUILDER_CODE_DATA_SUFFIX);
    }
    expect(report.blocked.length).toBeGreaterThanOrEqual(5);
    for (const item of report.blocked) {
      expect(item.result).not.toBe("ALLOWED");
      expect(item.builderCode).toBe(BASE_BUILDER_CODE);
    }
    const names = report.blocked.map((item) => item.name);
    expect(names).toContain("digest_replay");
    expect(names).toContain("receipt_expired");
    expect(names).toContain("terms_mismatch");
    expect(names).toContain("pass_replay");
    expect(names).toContain("amount_exceeds_pass");
    expect(getBuilderCodeCapabilities().dataSuffix.value).toBe(BASE_BUILDER_CODE_DATA_SUFFIX);
    const appended = appendBuilderCodeIdempotent("0x1234");
    expect(countBuilderCodeSuffix(appended)).toBe(1);
    expect(appendBuilderCodeIdempotent(appended)).toBe(appended);
  });

  it("blocks an expired pre-settlement receipt and a bad signature", async () => {
    const expired = await evaluateSessionPolicy({ now: 1798300301 });
    expect(expired.allowed).toBe(false);
    expect(expired.result).toBe("OUTSIDE_RECEIPT_WINDOW");
    const badSig = await evaluateSessionPolicy({ signer: () => `0x${"00".repeat(64)}` });
    expect(badSig.allowed).toBe(false);
    expect(badSig.result).toBe("BAD_SIGNATURE");
  });

  it("live-sepolia refuses other chains and uses Builder Code on every user operation", () => {
    const source = readFileSync(
      fileURLToPath(new URL("./live-sepolia.ts", import.meta.url)),
      "utf8",
    );
    expect(source).toContain("84532");
    expect(source).toContain("assertSepoliaChain");
    expect(source).toContain("onchainPass");
    expect(source).toContain("appendBuilderCodeIdempotent");
    expect(source).not.toContain("capabilities: builderCapabilities");
    expect(source).not.toContain("sendUserOperation({\n    callData: registerCallData,\n    capabilities");
    expect(source).toContain("bc_32m3uifx");
    expect(source).not.toMatch(/\b8453\b/);
    expect(source).not.toContain("@x402");
  });

  it("README marks the example as unaudited and states the hook limits", () => {
    const readme = readFileSync(
      fileURLToPath(new URL("./README.md", import.meta.url)),
      "utf8",
    );
    expect(readme.toLowerCase()).toContain("unaudited");
    expect(readme).toContain("0x322d97c9a57B828808950c74ab8e091812FFb41e");
    expect(readme.toLowerCase()).toContain("root validation bypasses hooks");
    expect(readme.toLowerCase()).toContain("signed offchain");
    expect(readme).toContain("do not pass through an ERC-7579 hook");
    expect(readme).toContain("bc_32m3uifx");
  });
});
