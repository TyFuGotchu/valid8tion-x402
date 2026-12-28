import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  computeReceiptFirstDigest,
  computeReceiptFirstTermsHash,
  verifyReceiptFirstV2,
  verifyReceiptFirstV2WithDns,
  type ReceiptFirstV2VerificationInput,
} from "./index.js";

const SELLER = `0x${"b2".repeat(20)}`;
const THIEF = `0x${"d4".repeat(20)}`;
const { cases } = JSON.parse(
  readFileSync(new URL("../test-fixtures/receipt-first/vectors.json", import.meta.url), "utf8")
) as { cases: (ReceiptFirstV2VerificationInput & { name: string })[] };
const base = cases.find((c) => c.name === "bound")!;
const { publicKey, privateKey } = generateKeyPairSync("ed25519");

/** The suite's `bound` case, signed again with another payToProof outcome or payTo. */
function receipt(outcome: string, payTo = SELLER): ReceiptFirstV2VerificationInput {
  const accepted = { ...base.accepted, payTo };
  const { signature: _old, ...unsigned } = { ...base.receipt, payToProof: { outcome }, termsHash: computeReceiptFirstTermsHash(accepted) } as Record<string, unknown>;
  const digest = computeReceiptFirstDigest(unsigned);
  const signature = `0x${sign(null, Buffer.from(digest.slice(2), "hex"), privateKey).toString("hex")}`;
  return {
    ...base,
    accepted,
    receipt: { ...unsigned, signature },
    authorization: { ...base.authorization, to: payTo, nonce: digest },
    jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), kid: "key-1" }] },
  };
}

/** DNS over HTTPS answered from memory. No test here uses the network. */
function dns(records: string[], { status = 0, hang = false } = {}): typeof fetch {
  return (async (input: RequestInfo | URL) => {
    if (hang) return new Promise<Response>(() => {});
    const name = new URL(String(input)).searchParams.get("name");
    if (name === null) return new Response("{}", { status: 404 }); // the seller's own site
    if (status !== 0) return Response.json({ Status: status });
    return Response.json(
      name === "_x402-payto.seller.example" && records.length
        ? { Status: 0, Answer: records.map((data) => ({ type: 16, TTL: 300, data: `"${data}"` })) }
        : { Status: 3 }
    );
  }) as typeof fetch;
}
const listed = dns([`v=x402payto1; a=${SELLER}`]);
const never = (async () => {
  throw new Error("looked up");
}) as typeof fetch;

describe("verifyReceiptFirstV2WithDns", () => {
  it("confirms a receipt that DNS backs up", async () => {
    const input = receipt("verified");
    const result = await verifyReceiptFirstV2WithDns(input, { fetch: listed });
    expect(result).toMatchObject({ ...verifyReceiptFirstV2(input), result: "BOUND" });
    expect(result.payToProofDns).toMatchObject({ reported: "verified", live: "verified", confirmed: true });
  });

  it.each(["verified", "absent", "unchecked", "forwarded", "malformed"])(
    "fails when DNS lists another address, whatever the receipt says (%s)",
    async (outcome) => {
      const input = receipt(outcome, THIEF);
      expect(verifyReceiptFirstV2(input).result).toBe("BOUND");
      expect(await verifyReceiptFirstV2WithDns(input, { fetch: listed })).toMatchObject({
        result: "PAYTO_FAILED", code: "PAYTO_FAILED", ok: false, bound: false,
        payToProofDns: { live: "mismatch", confirmed: false },
      });
    }
  );

  it.each([
    ["absent", []],
    ["malformed", ["v=x402payto1; a=nonsense!"]],
  ])("fails when the receipt says verified and DNS says %s", async (live, records) => {
    expect(await verifyReceiptFirstV2WithDns(receipt("verified"), { fetch: dns(records) })).toMatchObject({
      result: "PAYTO_FAILED", bound: false, payToProofDns: { live },
    });
  });

  it("lets a seller with no proof through, as the spec does", async () => {
    expect(await verifyReceiptFirstV2WithDns(receipt("absent"), { fetch: dns([]) })).toMatchObject({
      result: "BOUND", payToProofDns: { live: "absent", confirmed: true },
    });
  });

  it("never calls a failed or hanging lookup confirmed, and never fails the receipt on it", async () => {
    for (const fetch of [dns([], { status: 2 }), dns([], { hang: true }), never]) {
      for (const outcome of ["verified", "unchecked"]) {
        expect(await verifyReceiptFirstV2WithDns(receipt(outcome), { fetch, timeoutMs: 50 })).toMatchObject({
          result: "BOUND", payToProofDns: { live: "unchecked", confirmed: false },
        });
      }
    }
  });

  it("looks nothing up when the receipt fails offline", async () => {
    let lookups = 0;
    const counting = (async (...args: Parameters<typeof fetch>) => {
      lookups += 1;
      return listed(...args);
    }) as typeof fetch;
    const input = { ...receipt("verified"), acceptedKeys: [] };
    expect(await verifyReceiptFirstV2WithDns(input, { fetch: counting })).toEqual({
      ...verifyReceiptFirstV2(input), payToProofDns: null,
    });
    expect(lookups).toBe(0);
  });
});
