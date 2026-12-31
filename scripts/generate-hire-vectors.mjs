// Generates frozen Hire vectors from the site pure.ts and signing.ts rules.
// Run after npm run build: node scripts/generate-hire-vectors.mjs
import { createHash, createPrivateKey, sign as cryptoSign } from "node:crypto";
import { writeFileSync } from "node:fs";
import { buildHirePermission, buildHirePermissions, hireTierForHolder, summarizeHirePermission } from "../dist/hire.js";
import { HIRE_BUILDER_CODE_DATA_SUFFIX, liveRecordCanonicalJson } from "../dist/live-record.js";

const DEV_SEED = "8f1c0e5d5a5b4c3d2e1f00112233445566778899aabbccddeeff001122334455";
const PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const privateKey = createPrivateKey({ key: Buffer.concat([PREFIX, Buffer.from(DEV_SEED, "hex")]), format: "der", type: "pkcs8" });
const publicKey = createPrivateKey.publicKey ?? null;
const rawPublic = Buffer.from(
  (await import("node:crypto")).createPublicKey(privateKey).export({ format: "der", type: "spki" })
).subarray(-32);
const keyId = `v8clr_${createHash("sha256").update(rawPublic).digest("hex").slice(0, 16)}`;

function signObject(unsigned) {
  const payload = { ...unsigned, keyId };
  const signature = cryptoSign(null, Buffer.from(liveRecordCanonicalJson(payload), "utf8"), privateKey).toString("base64url");
  return { ...payload, signature };
}

const account = "0xaaa0000000000000000000000000000000000001";
const agent = "0xbbb0000000000000000000000000000000000002";
const agent2 = "0xccc0000000000000000000000000000000000003";
const usdc = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const weth = "0x4200000000000000000000000000000000000006";
const hireSwitch = "0xddd0000000000000000000000000000000000004";
const permissionInput = {
  account,
  agentKey: agent,
  allowedTokens: [usdc, weth],
  maxTradeUsdCents: 5000,
  maxDailyUsdCents: 15000,
  validUntil: 2_000_000_000,
  maxSlippageBps: 150,
  hireSwitch,
};
const permission = buildHirePermission(permissionInput);
const permissions = buildHirePermissions({
  account,
  agents: [{ agentKey: agent, listingId: "lst_aaaaaaaaaaaaaaaaaaaaaaaa" }, { agentKey: agent2, listingId: "lst_bbbbbbbbbbbbbbbbbbbbbbbb" }],
  allowedTokens: [usdc, weth],
  maxTradeUsdCents: 5000,
  maxDailyUsdCents: 15000,
  validUntil: 2_000_000_000,
  hireSwitch,
});
const baseEvent = {
  schema: "valid8.hire-switch.v1",
  hireId: "hire_aaaaaaaaaaaaaaaaaaaaaaaa",
  seq: 1,
  wallet: "0xeee0000000000000000000000000000000000005",
  fromListingId: "lst_aaaaaaaaaaaaaaaaaaaaaaaa",
  toListingId: "lst_bbbbbbbbbbbbbbbbbbbbbbbb",
  fromAgentKey: agent,
  toAgentKey: agent2,
  reasons: ["PERMIT_MISMATCH", "CAP_BREACH"],
  switchTxHash: "0x" + "ab".repeat(32),
  switchStatus: "sent",
  at: 1793606598,
};
const vectors = {
  schema: "valid8.hire.vectors.v1",
  source: "qas-main src/lib/valid8/hire/pure.ts, schemas.ts, monitor-service.ts and live-record/signing.ts",
  key: {
    testSeed: DEV_SEED,
    keyId,
    publicKeyBase64Url: rawPublic.toString("base64url"),
    publicKeyHex: rawPublic.toString("hex"),
    note: "Deterministic test key for frozen vectors only.",
  },
  builderCode: "bc_32m3uifx",
  dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX,
  permission: { input: permissionInput, expected: permission, summary: summarizeHirePermission(permission) },
  permissions: {
    input: {
      account,
      agents: [{ agentKey: agent, listingId: "lst_aaaaaaaaaaaaaaaaaaaaaaaa" }, { agentKey: agent2, listingId: "lst_bbbbbbbbbbbbbbbbbbbbbbbb" }],
      allowedTokens: [usdc, weth],
      maxTradeUsdCents: 5000,
      maxDailyUsdCents: 15000,
      validUntil: 2_000_000_000,
      hireSwitch,
    },
    expected: permissions,
  },
  switchEvents: {
    switched: {
      unsigned: baseEvent,
      expected: signObject(baseEvent),
    },
    deactivated: {
      unsigned: {
        ...baseEvent,
        seq: 2,
        fromListingId: "lst_bbbbbbbbbbbbbbbbbbbbbbbb",
        toListingId: null,
        fromAgentKey: agent2,
        toAgentKey: null,
        reasons: ["LOSS_LIMIT"],
        switchTxHash: null,
        switchStatus: "pending_operator_key",
        at: 1793606700,
      },
      expected: signObject({
        ...baseEvent,
        seq: 2,
        fromListingId: "lst_bbbbbbbbbbbbbbbbbbbbbbbb",
        toListingId: null,
        fromAgentKey: agent2,
        toAgentKey: null,
        reasons: ["LOSS_LIMIT"],
        switchTxHash: null,
        switchStatus: "pending_operator_key",
        at: 1793606700,
      }),
    },
    paymentPaused: {
      unsigned: {
        ...baseEvent,
        seq: 3,
        fromListingId: null,
        toListingId: null,
        fromAgentKey: null,
        toAgentKey: null,
        reasons: ["PAYMENT_GRACE_EXPIRED"],
        switchTxHash: null,
        switchStatus: "not_required",
        at: 1793610000,
      },
      expected: signObject({
        ...baseEvent,
        seq: 3,
        fromListingId: null,
        toListingId: null,
        fromAgentKey: null,
        toAgentKey: null,
        reasons: ["PAYMENT_GRACE_EXPIRED"],
        switchTxHash: null,
        switchStatus: "not_required",
        at: 1793610000,
      }),
    },
  },
  tiers: {
    cases: [
      { id: "free", input: { balanceRaw: (9_999n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "free" },
      { id: "holder-token", input: { balanceRaw: (10_000n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "holder" },
      { id: "pro-token", input: { balanceRaw: (50_000n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "pro" },
      { id: "scale-token", input: { balanceRaw: (250_000n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "scale" },
      { id: "whale-token", input: { balanceRaw: (1_000_000n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "whale" },
      { id: "holder-usd", input: { balanceRaw: (6250n * 10n ** 18n).toString(), priceUsdMicros: "4000" }, expectedKey: "holder" },
      { id: "pro-usd", input: { balanceRaw: (25_000n * 10n ** 18n).toString(), priceUsdMicros: "4000" }, expectedKey: "pro" },
      { id: "scale-usd", input: { balanceRaw: (125_000n * 10n ** 18n).toString(), priceUsdMicros: "4000" }, expectedKey: "scale" },
      { id: "whale-usd", input: { balanceRaw: (625_000n * 10n ** 18n).toString(), priceUsdMicros: "4000" }, expectedKey: "whale" },
      { id: "token-wins", input: { balanceRaw: (10_000n * 10n ** 18n).toString(), priceUsdMicros: "1000" }, expectedKey: "holder" },
      { id: "min-balance", input: { balanceRaw: (30_000n * 10n ** 18n).toString(), minBalanceRaw: (5_000n * 10n ** 18n).toString(), priceUsdMicros: "0" }, expectedKey: "free" },
    ],
  },
};
for (const item of vectors.tiers.cases) {
  item.expected = hireTierForHolder(item.input);
  if (item.expected.key !== item.expectedKey) throw new Error(`tier mismatch for ${item.id}`);
}
writeFileSync("test-fixtures/hire/vectors.json", JSON.stringify(vectors, null, 2) + "\n");
console.log("wrote test-fixtures/hire/vectors.json", keyId);
