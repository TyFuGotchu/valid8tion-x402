import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  DELIVERY_EVIDENCE_CODES,
  DELIVERY_EVIDENCE_SCHEMA,
  buildDeliveryReportMessage,
  computeDeliveryEvidenceDigest,
  createDeliveryEvidence,
  requestDeliveryEvidence,
  verifyDeliveryEvidence,
  verifyDeliveryEvidenceRemote,
  type CreateDeliveryEvidenceFields,
  type DeliveryEvidence,
} from "./index.js";
import {
  canonicalizeJcs,
  computePolicyVersion,
  computeReceiptFirstDigest,
  computeReceiptFirstTermsHash,
  jcsDigest,
  verifyReceiptFirstV2,
} from "./receipt-first-v2.js";

interface VerifyVector {
  name: string;
  kind: "verify";
  expect: string;
  input: Parameters<typeof verifyDeliveryEvidence>[0];
  mode1Expect?: string;
}

interface CreateVector {
  name: string;
  kind: "create";
  expect: string;
  fields: CreateDeliveryEvidenceFields;
  signer: "valid" | "short" | "throws" | "missing";
}

type Vector = VerifyVector | CreateVector;

const vectorsUrl = new URL("../test-fixtures/delivery-evidence/vectors.json", import.meta.url);
const rawVectors = readFileSync(vectorsUrl, "utf8");
const vectors = JSON.parse(rawVectors) as {
  keySeedHex: string;
  jwks: { keys: unknown[] };
  keyThumbprint: string;
  receipt: Record<string, unknown>;
  accepted: Record<string, unknown>;
  evidence: DeliveryEvidence;
  mode1RejectsEvidenceAs: string;
  cases: Vector[];
};

function seedKey() {
  const pkcs8 = Buffer.concat([
    Buffer.from("302e020100300506032b657004220420", "hex"),
    Buffer.from(vectors.keySeedHex, "hex"),
  ]);
  const privateKey = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
  const spki = createPublicKey(privateKey).export({ format: "der", type: "spki" }) as Buffer;
  const x = spki.subarray(spki.length - 32).toString("base64url");
  return { privateKey, x };
}

const { privateKey, x } = seedKey();

function seedSign(digest: string): string {
  return `0x${cryptoSign(null, Buffer.from(digest.slice(2), "hex"), privateKey).toString("hex")}`;
}

function makeSigner(kind: CreateVector["signer"]) {
  if (kind === "missing") return undefined as never;
  if (kind === "throws") return async () => {
    throw new Error("no key");
  };
  if (kind === "short") return async () => "0x12";
  return async (digest: string) => seedSign(digest);
}

function reseal(base: DeliveryEvidence, mutate: (evidence: Record<string, unknown>) => void) {
  const copy = structuredClone(base) as unknown as Record<string, unknown>;
  mutate(copy);
  delete copy.signature;
  delete copy.evidenceDigest;
  const digest = `0x${createHash("sha256").update(canonicalizeJcs(copy), "utf8").digest("hex")}`;
  copy.evidenceDigest = digest;
  copy.signature = seedSign(digest);
  return copy as unknown as DeliveryEvidence;
}

describe("delivery evidence (valid8.delivery-evidence.v1)", () => {
  it("pins the frozen vectors and covers every code", () => {
    expect(createHash("sha256").update(rawVectors).digest("hex")).toBe(
      "27c0bb4cc4ef1859dc8fbadba22effb3f1270424cc516d8b9900e4368a5a67b6",
    );
    const covered = new Set(vectors.cases.map((entry) => entry.expect));
    for (const code of DELIVERY_EVIDENCE_CODES) {
      expect(covered.has(code), `vector coverage for ${code}`).toBe(true);
    }
  });

  it("passes every frozen verify vector", () => {
    const failures: string[] = [];
    for (const entry of vectors.cases) {
      if (entry.kind !== "verify") continue;
      const result = verifyDeliveryEvidence(entry.input);
      if (result.result !== entry.expect) {
        failures.push(`${entry.name}: expected ${entry.expect}, got ${result.result}`);
      }
      if (entry.mode1Expect) {
        const mode1 = verifyReceiptFirstV2({
          ...entry.input,
          receipt: entry.input.evidence as Record<string, unknown>,
          authorization: {
            from: "0x000000000000000000000000000000000000a11c",
            to: vectors.accepted.payTo as string,
            value: vectors.accepted.amount as string,
            validAfter: "0",
            validBefore: "1798300290",
            nonce: jcsDigest(vectors.evidence),
          },
          requestedUrl: "https://seller.example/api/paid",
          policyObject: { delivery: { require: true } },
          publicSuffixes: ["example", "com"],
          settledAt: 1798300065,
        } as never);
        expect(mode1.result).toBe(entry.mode1Expect);
      }
    }
    expect(failures).toEqual([]);
    expect(vectors.cases.filter((entry) => entry.kind === "verify").length).toBeGreaterThan(15);
  });

  it("passes every frozen create vector", async () => {
    const failures: string[] = [];
    for (const entry of vectors.cases) {
      if (entry.kind !== "create") continue;
      const result = await createDeliveryEvidence(entry.fields, { sign: makeSigner(entry.signer) });
      const got = result.ok ? "ok" : result.code;
      if (got !== entry.expect) failures.push(`${entry.name}: expected ${entry.expect}, got ${got}`);
      if (result.ok) {
        expect(result.evidence.schema).toBe(DELIVERY_EVIDENCE_SCHEMA);
        expect(result.evidenceDigest).toMatch(/^0x[0-9a-f]{64}$/);
        expect(result.evidence.signature).toMatch(/^0x[0-9a-f]{128}$/);
        expect(computeDeliveryEvidenceDigest(result.evidence)).toBe(result.evidenceDigest);
      }
    }
    expect(failures).toEqual([]);
  });

  it("rejects a Mode 1 receipt as evidence and rejects evidence as a Mode 1 receipt", () => {
    const mode1AsEvidence = verifyDeliveryEvidence({
      evidence: vectors.receipt,
      receipt: vectors.receipt,
      accepted: vectors.accepted,
      jwks: vectors.jwks as never,
    });
    expect(mode1AsEvidence.result).toBe("WRONG_SCHEMA");
    expect(mode1AsEvidence.valid).toBe(false);

    const receiptDigest = computeReceiptFirstDigest(vectors.receipt);
    const mode1 = verifyReceiptFirstV2({
      receipt: vectors.evidence as unknown as Record<string, unknown>,
      accepted: vectors.accepted,
      authorization: {
        from: "0x000000000000000000000000000000000000a11c",
        to: vectors.accepted.payTo as string,
        value: vectors.accepted.amount as string,
        validAfter: "0",
        validBefore: "1798300290",
        nonce: receiptDigest,
      },
      requestedUrl: "https://seller.example/api/paid",
      jwks: vectors.jwks as never,
      policyObject: { delivery: { require: true } },
      publicSuffixes: ["example", "com"],
      settledAt: 1798300065,
    } as never);
    expect(mode1.bound).toBe(false);
    expect(mode1.result).toBe(vectors.mode1RejectsEvidenceAs);
  });

  it("builds a deterministic report message and posts it over HTTPS", async () => {
    const message = buildDeliveryReportMessage(vectors.evidence);
    expect(message).toBe(buildDeliveryReportMessage(vectors.evidence));
    expect(JSON.parse(message).schema).toBe("valid8.delivery-report.v1");

    const requests: Array<{ url: string; init: RequestInit | undefined }> = [];
    const fakeFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      requests.push({ url: String(input), init });
      return new Response(JSON.stringify({ accepted: true }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    const result = await requestDeliveryEvidence("https://seller.example/report", {
      evidence: vectors.evidence,
      fetch: fakeFetch,
    });
    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(requests.length).toBe(1);
    expect(requests[0].init?.method).toBe("POST");
    expect(requests[0].init?.body).toBe(message);

    const refused = await requestDeliveryEvidence("http://seller.example/report", {
      evidence: vectors.evidence,
      fetch: fakeFetch,
    });
    expect(refused.ok).toBe(false);
    expect(requests.length).toBe(1);
  });

  it("verifies remotely using a stub JWKS fetch", async () => {
    const calls: string[] = [];
    const fakeFetch = (async (input: RequestInfo | URL) => {
      calls.push(String(input));
      return new Response(JSON.stringify(vectors.jwks), { status: 200 });
    }) as typeof fetch;
    const result = await verifyDeliveryEvidenceRemote(
      {
        evidence: vectors.evidence,
        receipt: vectors.receipt,
        accepted: vectors.accepted,
        fetch: fakeFetch,
      },
    );
    expect(result.result).toBe("BOUND");
    expect(calls).toEqual(["https://issuer.example/.well-known/jwks.json"]);

    const noJwks = await verifyDeliveryEvidenceRemote(
      {
        evidence: vectors.evidence,
        receipt: vectors.receipt,
        accepted: vectors.accepted,
        fetch: (async () => new Response("nope", { status: 404 })) as typeof fetch,
      },
    );
    expect(noJwks.result).toBe("KEY_NOT_PUBLISHED");
  });

  it("keeps an own __proto__ field in the digest without polluting Object.prototype", async () => {
    const hostile = JSON.parse(
      JSON.stringify({
        ...vectors.evidence,
        signature: undefined,
        evidenceDigest: undefined,
        extra: "ok",
      }).replace('"extra":"ok"', '"__proto__":{"polluted":true},"extra":"ok"'),
    ) as Record<string, unknown>;
    expect(Object.prototype.hasOwnProperty.call(hostile, "__proto__")).toBe(true);
    const created = await createDeliveryEvidence(hostile, { sign: async (digest: string) => seedSign(digest) });
    expect(created.ok).toBe(true);
    if (!created.ok) return;
    expect(Object.prototype.hasOwnProperty.call(created.evidence, "__proto__")).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    const verified = verifyDeliveryEvidence({
      evidence: created.evidence,
      receipt: vectors.receipt,
      accepted: vectors.accepted,
      jwks: vectors.jwks as never,
    });
    expect(verified.result).toBe("BOUND");
    expect(Object.prototype.hasOwnProperty.call(created.evidence, "__proto__")).toBe(true);
  });

  it("snapshots evidence once so a flipping getter cannot replay another receipt", () => {
    const otherReceipt = structuredClone(vectors.receipt) as Record<string, unknown>;
    otherReceipt.resource = "https://seller.example/other";
    const otherDigest = computeReceiptFirstDigest(otherReceipt);
    const flipping: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(vectors.evidence)) {
      if (key === "receiptDigest") continue;
      Object.defineProperty(flipping, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    let reads = 0;
    Object.defineProperty(flipping, "receiptDigest", {
      enumerable: true,
      configurable: true,
      get() {
        reads += 1;
        return reads === 1 ? vectors.evidence.receiptDigest : otherDigest;
      },
    });
    const verified = verifyDeliveryEvidence({
      evidence: flipping,
      receipt: otherReceipt,
      accepted: vectors.accepted,
      jwks: vectors.jwks as never,
    });
    expect(reads).toBe(1);
    expect(verified.result).toBe("RECEIPT_MISMATCH");
    expect(verified.valid).toBe(false);
  });

  it("never throws on 2000 seeded delivery-evidence mutations", async () => {
    let seed = 0x8d31f0a7;
    const next = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed / 0x1_0000_0000;
    };
    const pick = <T,>(items: readonly T[]): T => items[Math.floor(next() * items.length) % items.length];
    const values: unknown[] = [
      undefined,
      null,
      true,
      false,
      0,
      1,
      -1,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      2 ** 54,
      "",
      "x",
      "0x",
      "0x" + "zz".repeat(32),
      "1e400",
      [],
      [1, 2],
      {},
      { outcome: "pass" },
      { __proto__: { polluted: true } },
    ];
    const keys: string[] = [
      "schema",
      "issuer",
      "receiptDigest",
      "termsHash",
      "outcome",
      "deliveredAt",
      "checkedAt",
      "expiry",
      "keyId",
      "alg",
      "signature",
      "evidenceDigest",
      "payer",
      "payTo",
      "resource",
      "extra",
    ];
    const baseEvidence = structuredClone(vectors.evidence) as unknown as Record<string, unknown>;
    const baseInput = {
      evidence: baseEvidence,
      receipt: structuredClone(vectors.receipt),
      accepted: structuredClone(vectors.accepted),
      jwks: structuredClone(vectors.jwks),
    };
    let confirmations = 0;
    for (let index = 0; index < 2000; index += 1) {
      const input = structuredClone(baseInput);
      const mode = Math.floor(next() * 6);
      if (mode <= 1) {
        const key = pick(keys);
        if (next() < 0.3) delete (input.evidence as Record<string, unknown>)[key];
        else (input.evidence as Record<string, unknown>)[key] = pick(values);
      } else if (mode === 2) {
        (input as Record<string, unknown>)[pick(["evidence", "receipt", "accepted", "jwks"])] = pick(values);
      } else if (mode === 3) {
        (input.receipt as Record<string, unknown>)[pick(["resource", "payer", "issuer", "termsHash"])] = pick(values);
      } else if (mode === 4) {
        (input.accepted as Record<string, unknown>)[pick(["payTo", "amount", "asset", "network"])] = pick(values);
      } else {
        const mutation = structuredClone(input.evidence) as Record<string, unknown>;
        mutation.signature = pick(values);
        mutation.evidenceDigest = pick(values);
        input.evidence = mutation;
      }
      try {
        const result = verifyDeliveryEvidence(input as never);
        expect(result.valid).toBe(result.result === "BOUND");
        expect(result.code).toBe(result.result);
        confirmations += 1;
      } catch (error) {
        throw new Error(`verifyDeliveryEvidence threw at ${index}: ${String(error)}`);
      }
      try {
        const created = await createDeliveryEvidence(
          (mode <= 1 ? input.evidence : pick(values)) as never,
          { sign: next() < 0.5 ? async (digest: string) => seedSign(digest) : (makeSigner(pick(["throws", "short", "valid"] as const))) },
        );
        expect(created.ok).toBe(created.ok === true);
      } catch (error) {
        throw new Error(`createDeliveryEvidence threw at ${index}: ${String(error)}`);
      }
    }
    expect(confirmations).toBe(2000);
    expect(computeDeliveryEvidenceDigest(vectors.evidence)).toBe(vectors.evidence.evidenceDigest);
    expect(computeReceiptFirstTermsHash(vectors.accepted)).toBe(vectors.evidence.termsHash);
    expect(computePolicyVersion({ delivery: { require: true } })).toMatch(/^sha256:[0-9a-f]{64}$/);
    void x;
    void reseal;
  });
});
