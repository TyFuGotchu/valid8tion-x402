import { describe, expect, it } from "vitest";
import { SafeUrlError, assertPublicHttpsUrl, isBlockedAddress, safeFetch } from "./safe-fetch";

describe("safe outbound urls", () => {
  it("allows the public Valid8 and seller origins", () => {
    expect(assertPublicHttpsUrl("https://quicksilveralgo.com/api/v1/status").hostname).toBe(
      "quicksilveralgo.com"
    );
    expect(assertPublicHttpsUrl("https://seller.example/api/paid").hostname).toBe("seller.example");
    expect(isBlockedAddress("8.8.8.8")).toBe(false);
  });

  it("rejects private, loopback, link-local, and non-https targets", () => {
    const rejected = [
      "http://quicksilveralgo.com/api",
      "https://user:pass@quicksilveralgo.com/",
      "https://127.0.0.1/",
      "https://10.1.2.3/",
      "https://169.254.169.254/",
      "https://192.168.1.1/",
      "https://172.16.0.1/",
      "https://0.0.0.1/",
      "https://100.64.0.1/",
      "https://localhost/",
      "https://metadata.google.internal/",
      "https://2130706433/",
      "https://127.0.0.01/",
      "https://[::1]/",
      "https://[fe80::1]/",
      "https://[fc00::1]/",
    ];
    for (const target of rejected) {
      expect(() => assertPublicHttpsUrl(target)).toThrow(SafeUrlError);
    }
  });

  it("aborts a fetch that does not finish within the timeout", async () => {
    let calls = 0;
    const hanging = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      calls += 1;
      await new Promise((_resolve, reject) => {
        const timer = setTimeout(() => reject(new Error("still open")), 5_000);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(timer);
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      });
      return new Response("late");
    }) as typeof fetch;

    await expect(
      safeFetch(hanging, "https://quicksilveralgo.com/api/v1/status", undefined, 1_000, false)
    ).rejects.toThrow(/abort/i);
    expect(calls).toBe(1);
  });
});
