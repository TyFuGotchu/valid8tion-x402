import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  createExpressPrecheckMiddleware,
  createHonoPrecheckMiddleware,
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

function expressRequest(index: number) {
  const context = fixture.cases[index].context as AnyRecord;
  return {
    url: fixture.cases[index].gate.requestedUrl,
    body: {
      paymentPayload: context.paymentPayload,
      requirements: context.requirements,
      declaredExtensions: context.declaredExtensions ?? {},
      transportContext: context.transportContext ?? {},
    },
  };
}

describe("Express precheck middleware", () => {
  it("calls next for a bound receipt", async () => {
    let nextCalls = 0;
    const middleware = createExpressPrecheckMiddleware(optionsFor(0));
    await middleware(expressRequest(0), {}, () => {
      nextCalls += 1;
    });
    expect(nextCalls).toBe(1);
  });

  it("returns 402 JSON with the decision for a blocked request", async () => {
    let status = 200;
    let payload: any = null;
    const middleware = createExpressPrecheckMiddleware(optionsFor(5));
    await middleware(
      expressRequest(5),
      {
        status(code: number) {
          status = code;
          return this;
        },
        json(body: unknown) {
          payload = body;
          return this;
        },
      },
      () => {
        throw new Error("next must not run");
      }
    );
    expect(status).toBe(402);
    expect(payload.error).toBe("valid8_precheck_blocked");
    expect(payload.code).toBe("MISSING_RECEIPT");
  });

  it("uses options.getContext when supplied", async () => {
    const middleware = createExpressPrecheckMiddleware({
      ...optionsFor(0),
      getContext: () => fixture.cases[5].context,
    });
    let status = 0;
    await middleware(
      {},
      {
        status(code: number) {
          status = code;
          return this;
        },
        json() {
          return this;
        },
      },
      () => {
        throw new Error("next must not run");
      }
    );
    expect(status).toBe(402);
  });

  it("blocks an oversized x402 header and an oversized body fail-closed", async () => {
    const headerMiddleware = createExpressPrecheckMiddleware(optionsFor(0));
    let headerStatus = 0;
    let headerBody: any = null;
    await headerMiddleware(
      {
        headers: { "x-payment": "a".repeat(70_000) },
        body: {},
      },
      {
        status(code: number) {
          headerStatus = code;
          return this;
        },
        json(body: unknown) {
          headerBody = body;
          return this;
        },
      },
      () => {
        throw new Error("next must not run");
      }
    );
    expect(headerStatus).toBe(402);
    expect(headerBody.code).toBe("GATE_ERROR");

    const bodyMiddleware = createExpressPrecheckMiddleware(optionsFor(0));
    let bodyStatus = 0;
    let bodyPayload: any = null;
    await bodyMiddleware(
      {
        headers: { "content-length": "2000000" },
        body: expressRequest(0).body,
      },
      {
        status(code: number) {
          bodyStatus = code;
          return this;
        },
        json(body: unknown) {
          bodyPayload = body;
          return this;
        },
      },
      () => {
        throw new Error("next must not run");
      }
    );
    expect(bodyStatus).toBe(402);
    expect(bodyPayload.code).toBe("GATE_ERROR");
  });

  it("clamps a hostile status code to 402", async () => {
    const middleware = createExpressPrecheckMiddleware({
      ...optionsFor(5),
      statusCode: 999,
    });
    let status = 0;
    await middleware(
      expressRequest(5),
      {
        status(code: number) {
          status = code;
          return this;
        },
        json() {
          return this;
        },
      },
      () => {
        throw new Error("next must not run");
      }
    );
    expect(status).toBe(402);
  });
});

describe("Hono precheck middleware", () => {
  it("calls next for a bound receipt", async () => {
    const request = expressRequest(0);
    const middleware = createHonoPrecheckMiddleware(optionsFor(0));
    let nextCalls = 0;
    const response = await middleware(
      {
        req: {
          url: "https://seller.example/data",
          raw: new Request("https://seller.example/data", { method: "POST" }),
          json: async () => request.body,
        },
      },
      async () => {
        nextCalls += 1;
      }
    );
    expect(response).toBeUndefined();
    expect(nextCalls).toBe(1);
  });

  it("returns a 402 response for a blocked request", async () => {
    const request = expressRequest(5);
    const middleware = createHonoPrecheckMiddleware(optionsFor(5));
    const response = (await middleware(
      {
        req: {
          url: "https://seller.example/data",
          raw: new Request("https://seller.example/data", { method: "POST" }),
          json: async () => request.body,
        },
      },
      async () => {
        throw new Error("next must not run");
      }
    )) as Response;
    expect(response.status).toBe(402);
    const body = (await response.json()) as AnyRecord;
    expect(body.error).toBe("valid8_precheck_blocked");
    expect(body.code).toBe("MISSING_RECEIPT");
  });

  it("blocks an oversized content-length before parsing the body", async () => {
    let jsonCalled = false;
    const middleware = createHonoPrecheckMiddleware(optionsFor(0));
    const response = (await middleware(
      {
        req: {
          url: "https://seller.example/data",
          raw: {
            url: "https://seller.example/data",
            headers: new Headers({ "content-length": "2000000" }),
          } as any,
          json: async () => {
            jsonCalled = true;
            return {};
          },
        },
        json: (body: unknown, status?: number) =>
          new Response(JSON.stringify(body), {
            status,
            headers: { "content-type": "application/json" },
          }),
      },
      async () => {
        throw new Error("next must not run");
      }
    )) as Response;
    expect(jsonCalled).toBe(false);
    expect(response.status).toBe(402);
    expect(((await response.json()) as any).code).toBe("GATE_ERROR");
  });

  it("supports a context getter", async () => {
    const middleware = createHonoPrecheckMiddleware({
      ...optionsFor(0),
      getContext: (request: any) => request.context,
    });
    const response = (await middleware(
      { context: fixture.cases[5].context },
      async () => {
        throw new Error("next must not run");
      }
    )) as Response;
    expect(response.status).toBe(402);
  });
});
