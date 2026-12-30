import { describe, expect, it } from "vitest";
import {
  attachValid8Axios,
  attachValid8Fetch,
  autoAttachValid8Axios,
  createAutoAttachedFetch,
  type AxiosLikeRequestConfig,
} from "./index.js";

function healthyFetch(calls: Array<{ url: string; headers?: HeadersInit }>): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, headers: init?.headers });
    if (url.includes("/health")) {
      return new Response(JSON.stringify({ agentId: "123", score: 95, status: "Healthy" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response("ok", { status: 200 });
  }) as unknown as typeof fetch;
}

function offlineFetch(): typeof fetch {
  return (async () => {
    throw new Error("offline");
  }) as unknown as typeof fetch;
}

function offlineHealthFetch(): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    if (String(input).includes("/health")) throw new Error("offline");
    return new Response("ok", { status: 200 });
  }) as unknown as typeof fetch;
}

describe("buyer fetch auto-attach", () => {
  it("allows a healthy agent and sends the integrator header", async () => {
    const calls: Array<{ url: string; headers?: HeadersInit }> = [];
    const attached = attachValid8Fetch(healthyFetch(calls), {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
      integrator: "acme",
    });
    const response = await attached.fetch("https://seller.example/paid");
    expect(response.status).toBe(200);
    expect(calls.some((call) => call.url.includes("/health"))).toBe(true);
    const healthHeaders = JSON.stringify(calls.find((call) => call.url.includes("/health"))?.headers ?? {});
    expect(healthHeaders).toContain("X-Valid8-Integrator");
    expect(healthHeaders).toContain("acme");
    attached.restore();
  });

  it("is fail-closed by default when Valid8 is unavailable", async () => {
    const attached = attachValid8Fetch(offlineFetch(), {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
    });
    await expect(attached.fetch("https://seller.example/paid")).rejects.toThrow();
  });

  it("handles null options without throwing and rejects a non-fetch input", async () => {
    const calls: Array<{ url: string; headers?: HeadersInit }> = [];
    const attached = attachValid8Fetch(healthyFetch(calls), null as any);
    const response = await attached.fetch("https://seller.example/paid", undefined, {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
    });
    expect(response.status).toBe(200);
    attached.restore();
    expect(() => createAutoAttachedFetch(null as any)).toThrow(TypeError);
  });

  it("can be configured fail-open explicitly", async () => {
    const warnings: string[] = [];
    const fetchImpl = createAutoAttachedFetch(offlineHealthFetch(), {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
      failClosed: false,
      onWarning: (warning) => warnings.push(warning.code),
    });
    const response = await fetchImpl("https://seller.example/paid");
    expect(response.status).toBe(200);
    expect(warnings.length).toBeGreaterThan(0);
  });
});

describe("buyer axios auto-attach", () => {
  function fakeAxios() {
    let handler: ((config: AxiosLikeRequestConfig) => Promise<AxiosLikeRequestConfig>) | null = null;
    const ejected: unknown[] = [];
    const axios = {
      interceptors: {
        request: {
          use(onFulfilled: (config: AxiosLikeRequestConfig) => Promise<AxiosLikeRequestConfig>) {
            handler = onFulfilled;
            return 7;
          },
          eject(id: unknown) {
            ejected.push(id);
          },
        },
      },
    };
    return { axios, run: (config: AxiosLikeRequestConfig) => handler!(config), ejected };
  }

  it("allows a healthy agent and returns the config", async () => {
    const calls: Array<{ url: string; headers?: HeadersInit }> = [];
    const fake = fakeAxios();
    const attached = attachValid8Axios(fake.axios, {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
      fetchImpl: healthyFetch(calls),
    });
    const config = { url: "https://seller.example/paid", method: "GET" };
    const result = await fake.run(config);
    expect(result).toBe(config);
    expect(calls.some((call) => call.url.includes("/health"))).toBe(true);
    attached.detach();
    expect(fake.ejected).toEqual([7]);
  });

  it("rejects by default when Valid8 is unavailable", async () => {
    const fake = fakeAxios();
    autoAttachValid8Axios(fake.axios, {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
      fetchImpl: offlineFetch(),
    });
    await expect(fake.run({ url: "https://seller.example/paid" })).rejects.toThrow();
  });

  it("allows explicitly in fail-open mode", async () => {
    const fake = fakeAxios();
    const warnings: string[] = [];
    attachValid8Axios(fake.axios, {
      agentId: "123",
      healthBaseUrl: "https://valid8.example",
      fetchImpl: offlineHealthFetch(),
      failClosed: false,
      onWarning: (warning) => warnings.push(warning.code),
    });
    const config = { url: "https://seller.example/paid" };
    await expect(fake.run(config)).resolves.toBe(config);
    expect(warnings.length).toBeGreaterThan(0);
  });
});
