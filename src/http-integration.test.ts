import { readFileSync } from "node:fs";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { Hono } from "hono";
import { serve } from "@hono/node-server";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  createExpressPrecheckMiddleware,
  createHonoPrecheckMiddleware,
  type PrecheckGateOptions,
  type PrecheckMiddlewareOptions,
} from "./index.js";

type AnyRecord = Record<string, any>;
type Scenario =
  | "valid"
  | "missing"
  | "tampered"
  | "wrongPayTo"
  | "expired"
  | "malformedHeader"
  | "gateError";

const fixture = JSON.parse(
  readFileSync(new URL("../test-fixtures/precheck-gate/vectors.json", import.meta.url), "utf8")
) as AnyRecord;

const SCENARIOS: Array<{
  name: Scenario;
  caseIndex: number | null;
  expectedStatus: number;
  expectedCode: string | null;
}> = [
  { name: "valid", caseIndex: 0, expectedStatus: 200, expectedCode: null },
  { name: "missing", caseIndex: 5, expectedStatus: 402, expectedCode: "MISSING_RECEIPT" },
  { name: "tampered", caseIndex: 18, expectedStatus: 402, expectedCode: "BAD_SIGNATURE" },
  { name: "wrongPayTo", caseIndex: 7, expectedStatus: 402, expectedCode: "TERMS_MISMATCH" },
  { name: "expired", caseIndex: 19, expectedStatus: 402, expectedCode: "OUTSIDE_RECEIPT_WINDOW" },
  { name: "malformedHeader", caseIndex: 5, expectedStatus: 402, expectedCode: "MISSING_RECEIPT" },
  { name: "gateError", caseIndex: null, expectedStatus: 402, expectedCode: "GATE_ERROR" },
];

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

function optionsForScenario(scenario: Scenario): PrecheckMiddlewareOptions {
  const entry = SCENARIOS.find((item) => item.name === scenario);
  if (!entry) return {};
  if (entry.caseIndex === null) {
    return {
      mode: "enforce",
      getContext: () => {
        throw new Error("context error");
      },
    };
  }
  return optionsFor(entry.caseIndex);
}

function requestBody(index: number): Record<string, unknown> {
  const context = fixture.cases[index].context as AnyRecord;
  return {
    paymentPayload: context.paymentPayload,
    requirements: context.requirements,
    declaredExtensions: context.declaredExtensions ?? {},
    transportContext: context.transportContext ?? {},
  };
}

const hits = {
  express: {} as Record<string, number>,
  hono: {} as Record<string, number>,
};

let expressServer: Server;
let honoServer: Server;
let expressBase = "";
let honoBase = "";

beforeAll(async () => {
  const expressApp = express();
  expressApp.use(express.json());
  expressApp.post("/pay/:scenario", async (req, res) => {
    const scenario = req.params.scenario as Scenario;
    const middleware = createExpressPrecheckMiddleware(optionsForScenario(scenario));
    await middleware(req, res, async () => {
      hits.express[scenario] = (hits.express[scenario] ?? 0) + 1;
      res.status(200).json({ ok: true, scenario });
    });
  });
  await new Promise<void>((resolve, reject) => {
    expressServer = expressApp.listen(0, "127.0.0.1", () => resolve());
    expressServer.once("error", reject);
  });
  const expressPort = (expressServer.address() as AddressInfo).port;
  expressBase = `http://127.0.0.1:${expressPort}`;

  const honoApp = new Hono();
  honoApp.post(
    "/pay/:scenario",
    async (c, next) => {
      const scenario = c.req.param("scenario") as Scenario;
      const middleware = createHonoPrecheckMiddleware(optionsForScenario(scenario));
      return middleware(c, next);
    },
    (c) => {
      const scenario = c.req.param("scenario") as Scenario;
      hits.hono[scenario] = (hits.hono[scenario] ?? 0) + 1;
      return c.json({ ok: true, scenario });
    }
  );
  honoServer = serve({ fetch: honoApp.fetch, port: 0, hostname: "127.0.0.1" });
  await new Promise<void>((resolve, reject) => {
    if (honoServer.listening) {
      resolve();
      return;
    }
    honoServer.once("listening", () => resolve());
    honoServer.once("error", reject);
  });
  const honoPort = (honoServer.address() as AddressInfo).port;
  honoBase = `http://127.0.0.1:${honoPort}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => expressServer.close(() => resolve()));
  await new Promise<void>((resolve) => honoServer.close(() => resolve()));
});

async function sendScenario(base: string, scenario: Scenario, caseIndex: number | null) {
  const url = `${base}/pay/${scenario}`;
  if (scenario === "malformedHeader") {
    return fetch(url, {
      method: "POST",
      headers: { "x-payment": "%%%not-valid-header%%%" },
    });
  }
  const body = caseIndex === null ? {} : requestBody(caseIndex);
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("real Express and Hono precheck middleware integration", () => {
  for (const framework of ["express", "hono"] as const) {
    for (const scenario of SCENARIOS) {
      it(`${framework}: ${scenario.name}`, async () => {
        const base = framework === "express" ? expressBase : honoBase;
        const before = hits[framework][scenario.name] ?? 0;
        const response = await sendScenario(base, scenario.name, scenario.caseIndex);
        const payload = (await response.json()) as AnyRecord;
        expect(response.status).toBe(scenario.expectedStatus);
        expect(response.headers.get("content-type") ?? "").toContain("application/json");
        if (scenario.expectedStatus === 200) {
          expect(payload).toEqual({ ok: true, scenario: scenario.name });
          expect(hits[framework][scenario.name]).toBe(before + 1);
        } else {
          expect(payload).toMatchObject({
            error: "valid8_precheck_blocked",
            code: scenario.expectedCode,
            reason: scenario.expectedCode,
          });
          expect(payload.decision).toMatchObject({
            allowed: false,
            blocked: true,
            mode: "enforce",
            code: scenario.expectedCode,
          });
          expect(hits[framework][scenario.name] ?? 0).toBe(before);
        }
      });
    }
  }
});
