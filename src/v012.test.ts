import { describe, expect, it, vi } from "vitest";
import { listClearanceReceiptsByWallet } from "./index.js";

const SELLER = `0x${"b2".repeat(20)}`;

function receiptFor(network: string) {
  return { receiptId: "v8clr_aaaaaaaaaaaa", payment: { network } };
}

function respond(items: unknown[]) {
  return vi.fn(async () => Response.json({ ok: true, items, nextCursor: null, role: "payer" }));
}

describe("0.11.2 Sepolia receipt labels", () => {
  it("passes through labels when the server returns matching values", async () => {
    const fetchImpl = respond([
      { receiptId: "a", networkLabel: "Base Sepolia", testnet: true, receipt: receiptFor("eip155:84532") },
      { receiptId: "b", networkLabel: "Base", testnet: false, receipt: receiptFor("eip155:8453") },
    ]);
    const result = await listClearanceReceiptsByWallet(SELLER, { fetchImpl: fetchImpl as never });
    expect(result.items[0]).toMatchObject({ networkLabel: "Base Sepolia", testnet: true });
    expect(result.items[1]).toMatchObject({ networkLabel: "Base", testnet: false });
    expect(result.items[0].networkLabelMismatch).toBeUndefined();
    expect(result.items[1].networkLabelMismatch).toBeUndefined();
  });

  it("derives labels when the server omits them", async () => {
    const fetchImpl = respond([
      { receiptId: "a", receipt: receiptFor("eip155:84532") },
      { receiptId: "b", receipt: receiptFor("eip155:8453") },
    ]);
    const result = await listClearanceReceiptsByWallet(SELLER, { fetchImpl: fetchImpl as never });
    expect(result.items[0]).toMatchObject({ networkLabel: "Base Sepolia", testnet: true });
    expect(result.items[1]).toMatchObject({ networkLabel: "Base", testnet: false });
  });

  it("keeps the derived label and reports a mismatch when the server label disagrees", async () => {
    const fetchImpl = respond([
      { receiptId: "a", networkLabel: "Base", testnet: false, receipt: receiptFor("eip155:84532") },
      { receiptId: "b", networkLabel: 123, testnet: "no", receipt: receiptFor("eip155:84532") },
      { receiptId: "c", networkLabel: "Base Sepolia", testnet: true, receipt: receiptFor("eip155:8453") },
    ]);
    const result = await listClearanceReceiptsByWallet(SELLER, { fetchImpl: fetchImpl as never });
    expect(result.items[0]).toMatchObject({ networkLabel: "Base Sepolia", testnet: true, networkLabelMismatch: true });
    expect(result.items[1]).toMatchObject({ networkLabel: "Base Sepolia", testnet: true, networkLabelMismatch: true });
    expect(result.items[2]).toMatchObject({ networkLabel: "Base", testnet: false, networkLabelMismatch: true });
  });

  it("sends network as a query parameter and filters items client-side", async () => {
    const fetchImpl = respond([
      { receiptId: "a", receipt: receiptFor("eip155:84532") },
      { receiptId: "b", receipt: receiptFor("eip155:8453") },
    ]);
    const result = await listClearanceReceiptsByWallet(SELLER, {
      network: "eip155:84532",
      fetchImpl: fetchImpl as never,
    });
    const url = String(fetchImpl.mock.calls[0][0]);
    expect(url).toContain("network=eip155%3A84532");
    expect(result.items.map((item) => item.receiptId)).toEqual(["a"]);
  });

  it("handles malformed lookup responses without throwing or prototype pollution", async () => {
    const cases: unknown[] = [null, [], "text", 12, { ok: true, items: null }, { ok: true, items: {} }];
    for (const body of cases) {
      const fetchImpl = vi.fn(async () => Response.json(body));
      const result = await listClearanceReceiptsByWallet(SELLER, { fetchImpl: fetchImpl as never });
      expect(typeof result.ok).toBe("boolean");
      expect(Array.isArray(result.items)).toBe(true);
    }
    const tricky = [
      null,
      1,
      "x".repeat(100000),
      [],
      { receipt: null },
      { receipt: [] },
      { receipt: "x" },
      { receipt: { payment: null } },
      { receipt: { payment: [] } },
      { receipt: { payment: { network: "x".repeat(100000) } } },
      { receipt: { payment: { network: "eip155:84532" } }, networkLabel: "x".repeat(100000), testnet: 1 },
      { receipt: receiptFor("eip155:84532"), ["__proto__"]: { polluted: true } },
    ];
    const fetchImpl = vi.fn(async () => Response.json({ ok: true, items: tricky }));
    const result = await listClearanceReceiptsByWallet(SELLER, { fetchImpl: fetchImpl as never });
    expect(result.ok).toBe(true);
    expect(result.items.every((item) => item && typeof item === "object" && !Array.isArray(item))).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    for (const item of result.items) {
      expect([undefined, "Base", "Base Sepolia"]).toContain(item.networkLabel);
      expect(["undefined", "boolean"]).toContain(typeof item.testnet);
    }
  });
});
