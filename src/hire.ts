/**
 * Valid8 Hire helpers for agents and wallets.
 *
 * Agent side: signed assignments and limits, a hired trade-permit guard.
 * Verification: signed valid8.hire-switch.v1 events.
 * Wallet side: Smart Sessions permission objects and a plain-language summary.
 * Tiers: read a holder's Valid8 tier from token count or the dollar ceiling.
 *
 * Not financial advice. Agents can lose money. Past results do not predict future results.
 */
import { createHash, verify as cryptoVerify } from "node:crypto";
import { canonicalJson, loadEd25519PublicKey } from "./clearance.js";
import { integratorHeaders } from "./attribution.js";
import { VALID8_API_TIMEOUT_MS, safeFetch } from "./safe-fetch.js";
import {
  appendBuilderCode,
  computeIntentHash,
  computeStateHash,
  createAsyncPermitSigner,
  HIRE_BUILDER_CODE,
  HIRE_BUILDER_CODE_DATA_SUFFIX,
  LiveRecordClient,
  LiveRecordApiError,
  TradePermitGuardError,
  verifyPermit,
  type AssetState,
  type LiveVerificationKey,
  type PermitRequestInput,
  type PermitSignFunction,
  type SignContext,
  type TradePermit,
  type VerificationResult,
} from "./live-record.js";

export const HIRE_PRODUCT = "Valid8 Hire";
export const HIRE_CHAIN_ID = 8453;
export const HIRE_SPEC_VERSION = "1.0.0";
export const HIRE_HOST = "https://valid8tion.xyz";
export const HIRE_ALIAS_HOST = "https://quicksilveralgo.com";

export const HIRE_SWITCH_SCHEMA = "valid8.hire-switch.v1";
export const HIRE_PERMISSION_SCHEMA = "valid8.hire-permission.v1";
export const HIRE_LISTING_SCHEMA = "valid8.hire-listing.v1";
export const HIRE_PAYMENT_SCHEMA = "valid8.hire-payment.v1";

export const HIRE_DISCLAIMER =
  "Not financial advice. Agents can lose money. Past results do not predict future results. You stay in control of your wallet and can revoke at any time.";

export const HIRE_PAY_TO = "0xB303c98412fDE07780D574BFcbB8Be650745D8c7";
export const HIRE_USDC_ADDRESS = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const HIRE_VLD8_ADDRESS = "0xB0056eD040Fe446e9800ef24fF0eaa13aD6261a2";
export const HIRE_ROUTER_ALLOWLIST = [
  {
    address: "0x2626664c2603336e57b271c5c0b26f421741e481",
    name: "Uniswap V3 SwapRouter02",
    functions: ["exactInputSingle", "exactInput"],
  },
] as const;
export const HIRE_DEFAULT_MAX_SLIPPAGE_BPS = 100;
export const HIRE_MIN_MAX_SLIPPAGE_BPS = 10;
export const HIRE_MAX_MAX_SLIPPAGE_BPS = 500;
export const HIRE_MAX_ROSTER = 20;
export const HIRE_GRACE_DAYS = 3;

export const HIRE_ROUTES = {
  page: "/hire",
  builderPage: "/hire/builder",
  listings: "/api/v1/hire/listings",
  hires: "/api/v1/hire/hires",
  revoke: "/api/v1/hire/revoke",
  valuation: "/api/v1/hire/valuation",
  assignments: "/api/v1/hire/assignments",
  limits: "/api/v1/hire/limits",
  roster: "/api/v1/hire/roster",
  status: "/api/v1/hire/status",
  trades: "/api/v1/hire/trades",
  payment: "/api/v1/hire/payment",
  access: "/api/v1/hire/access",
  accessSubscribe: "/api/v1/hire/access/subscribe",
  discovery: "/.well-known/valid8-hire.json",
} as const;

export const HIRE_GUARD_ABI = [
  "function setRoster(address[] agents)",
  "function setActive(uint8 index)",
  "function revokeAll()",
  "function advance(address account, uint256 steps, address expectedCurrent)",
  "function deactivateAll(address account)",
  "function isActive(address account, address agent) view returns (bool)",
  "function getRoster(address account) view returns (address[] agents, uint8 activeIndex, bool enabled)",
  "event RosterSet(address indexed account, address[] agents)",
  "event ActiveSet(address indexed account, uint8 indexed index, address indexed agent)",
  "event Switched(address indexed account, address indexed previousAgent, address indexed nextAgent, uint8 index)",
  "event DeactivatedAll(address indexed account, address indexed previousAgent)",
  "event RevokedAll(address indexed account)",
] as const;

export const HIRE_HIGH_RISK_REASONS = [
  "LOSS_LIMIT",
  "PERMIT_MISSING",
  "PERMIT_MISMATCH",
  "CAP_BREACH",
  "LISTING_SUSPENDED",
  "RECORD_CLOSED",
  "PAYMENT_GRACE_EXPIRED",
] as const;

/* ------------------------------------------------------------------ *
 * Permission objects and plain-language summary (wallet side)
 * ------------------------------------------------------------------ */

export interface HirePermission {
  schema: string;
  chainId: 8453;
  version: "erc7579-smart-sessions-v1";
  account: string;
  agent: string;
  hireSwitch: string | null;
  activeCheck: "HireSwitch.isActive(account, agent)";
  calls: Array<{ target: string; functions: string[]; recipientParam: string }>;
  allowedTokens: string[];
  recipient: string;
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  maxSlippageBps: number;
  minOutRule: string;
  validUntil: number;
  maxUsesPerDay: null;
  revoke: "User calls HireSwitch.setRoster(empty) or revokeAll() in one transaction.";
  builderCode: string;
  dataSuffix: string;
}

export const HIRE_MIN_OUT_RULE =
  "Every swap must set amountOutMinimum >= referenceOut * (1 - maxSlippageBps / 10000). Reference is the Chainlink feed or allowlisted pool quote for the pair; if no fresh reference is available, the trade is blocked.";
export const HIRE_REVOKE_RULE = "User calls HireSwitch.setRoster(empty) or revokeAll() in one transaction.";

function isRecord(value: unknown): value is Record<string, any> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isAddress(value: unknown): value is string {
  return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value);
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export interface BuildHirePermissionInput {
  account: string;
  agentKey: string;
  allowedTokens: string[];
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  validUntil: number;
  maxSlippageBps?: number;
  hireSwitch?: string | null;
}

export function buildHirePermission(input: BuildHirePermissionInput): HirePermission {
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw new TypeError("permission input object is required.");
  if (!isAddress(input.account)) throw new TypeError("account must be an address.");
  if (!isAddress(input.agentKey)) throw new TypeError("agentKey must be an address.");
  if (!Array.isArray(input.allowedTokens) || input.allowedTokens.length === 0 || input.allowedTokens.length > 50) {
    throw new TypeError("allowedTokens must be a non-empty list of token addresses.");
  }
  if (input.allowedTokens.some((token) => !isAddress(token))) throw new TypeError("allowedTokens must contain addresses.");
  if (!isSafeInt(input.maxTradeUsdCents) || input.maxTradeUsdCents <= 0) throw new TypeError("maxTradeUsdCents must be a positive integer.");
  if (!isSafeInt(input.maxDailyUsdCents) || input.maxDailyUsdCents < input.maxTradeUsdCents) {
    throw new TypeError("maxDailyUsdCents must be an integer at or above maxTradeUsdCents.");
  }
  if (!isSafeInt(input.validUntil) || input.validUntil <= 0) throw new TypeError("validUntil must be an integer unix time.");
  if (input.hireSwitch != null && !isAddress(input.hireSwitch)) throw new TypeError("hireSwitch must be an address or null.");
  const rawSlippage = input.maxSlippageBps ?? HIRE_DEFAULT_MAX_SLIPPAGE_BPS;
  if (typeof rawSlippage !== "number" || !Number.isFinite(rawSlippage)) throw new TypeError("maxSlippageBps must be a finite number.");
  const maxSlippageBps = Math.max(10, Math.min(500, Math.trunc(rawSlippage)));
  return {
    schema: HIRE_PERMISSION_SCHEMA,
    chainId: HIRE_CHAIN_ID,
    version: "erc7579-smart-sessions-v1",
    account: input.account.toLowerCase(),
    agent: input.agentKey.toLowerCase(),
    hireSwitch: input.hireSwitch ?? null,
    activeCheck: "HireSwitch.isActive(account, agent)",
    calls: HIRE_ROUTER_ALLOWLIST.map((router) => ({
      target: router.address,
      functions: [...router.functions],
      recipientParam: "recipient=account",
    })),
    allowedTokens: [...new Set(input.allowedTokens.map((token) => token.toLowerCase()))],
    recipient: input.account.toLowerCase(),
    maxTradeUsdCents: input.maxTradeUsdCents,
    maxDailyUsdCents: input.maxDailyUsdCents,
    maxSlippageBps,
    minOutRule: HIRE_MIN_OUT_RULE,
    validUntil: input.validUntil,
    maxUsesPerDay: null,
    revoke: HIRE_REVOKE_RULE,
    builderCode: HIRE_BUILDER_CODE,
    dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX,
  };
}

export interface HirePermissionSummary {
  agent: string;
  can: string[];
  cannot: string[];
}

export function summarizeHirePermission(permission: HirePermission): HirePermissionSummary {
  if (!isRecord(permission) || permission.schema !== HIRE_PERMISSION_SCHEMA) {
    throw new TypeError("permission object is required.");
  }
  return {
    agent: permission.agent,
    can: [
      "Call allowlisted swap router functions.",
      "Swap allowlisted tokens only.",
      `Spend up to ${permission.maxTradeUsdCents} USDC cents per trade and ${permission.maxDailyUsdCents} USDC cents per day.`,
      "Send the bought tokens to your own smart account.",
    ],
    cannot: [
      "Withdraw funds.",
      "Approve tokens or call arbitrary contracts.",
      "Change the recipient, roster, caps, or expiry.",
      "Trade after Valid8 deactivates this agent or the permission expires.",
    ],
  };
}

export interface BuildHirePermissionsInput {
  account: string;
  agents: Array<{
    agentKey: string;
    listingId?: string;
    validUntil?: number;
    maxTradeUsdCents?: number;
    maxDailyUsdCents?: number;
    maxSlippageBps?: number;
    hireSwitch?: string | null;
  }>;
  allowedTokens: string[];
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  validUntil: number;
  maxSlippageBps?: number;
  hireSwitch?: string | null;
}

export interface BuiltHirePermissions {
  permissions: Array<{ agent: string; listingId: string | null; permission: HirePermission }>;
  summary: Array<HirePermissionSummary & { listingId: string | null }>;
  disclaimer: string;
}

export function buildHirePermissions(input: BuildHirePermissionsInput): BuiltHirePermissions {
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw new TypeError("input object is required.");
  if (!Array.isArray(input.agents) || input.agents.length === 0 || input.agents.length > HIRE_MAX_ROSTER) {
    throw new TypeError(`agents must contain 1 to ${HIRE_MAX_ROSTER} entries.`);
  }
  const permissions: BuiltHirePermissions["permissions"] = [];
  const summary: BuiltHirePermissions["summary"] = [];
  const seen = new Set<string>();
  for (const entry of input.agents) {
    if (!isRecord(entry)) throw new TypeError("each agent entry must be an object.");
    const key = String(entry.agentKey).toLowerCase();
    if (seen.has(key)) throw new TypeError("agent keys must be unique.");
    seen.add(key);
    const permission = buildHirePermission({
      account: input.account,
      agentKey: entry.agentKey,
      allowedTokens: input.allowedTokens,
      maxTradeUsdCents: entry.maxTradeUsdCents ?? input.maxTradeUsdCents,
      maxDailyUsdCents: entry.maxDailyUsdCents ?? input.maxDailyUsdCents,
      maxSlippageBps: entry.maxSlippageBps ?? input.maxSlippageBps,
      validUntil: entry.validUntil ?? input.validUntil,
      hireSwitch: entry.hireSwitch ?? input.hireSwitch ?? null,
    });
    const listingId = typeof entry.listingId === "string" && entry.listingId ? entry.listingId : null;
    permissions.push({ agent: permission.agent, listingId, permission });
    const item = summarizeHirePermission(permission);
    summary.push({ ...item, listingId });
  }
  return { permissions, summary, disclaimer: HIRE_DISCLAIMER };
}

/* ------------------------------------------------------------------ *
 * HireSwitch event verification
 * ------------------------------------------------------------------ */

export const HIRE_SWITCH_FIELDS = [
  "schema",
  "hireId",
  "seq",
  "wallet",
  "fromListingId",
  "toListingId",
  "fromAgentKey",
  "toAgentKey",
  "reasons",
  "switchTxHash",
  "switchStatus",
  "at",
  "keyId",
  "signature",
] as const;

function canonicalValuesOk(value: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (value === null) return true;
  const type = typeof value;
  if (type === "string" || type === "boolean") return true;
  if (type === "number") return Number.isSafeInteger(value) && !Object.is(value, -0);
  if (Array.isArray(value)) return value.every((item) => canonicalValuesOk(item, depth + 1));
  if (isRecord(value)) return Object.values(value).every((item) => canonicalValuesOk(item, depth + 1));
  return false;
}

export function verifyHireSwitchEvent(
  event: unknown,
  keys: readonly LiveVerificationKey[]
): VerificationResult {
  if (!isRecord(event)) return { valid: false, reasons: ["object_malformed"], schema: null, keyId: null };
  const schema = typeof event.schema === "string" ? event.schema : null;
  const keyId = typeof event.keyId === "string" ? event.keyId : null;
  if (schema === null) return { valid: false, reasons: ["missing_field"], schema: null, keyId };
  if (schema !== HIRE_SWITCH_SCHEMA) return { valid: false, reasons: ["schema_mismatch"], schema, keyId };
  const reasons: string[] = [];
  if (!canonicalValuesOk(event)) reasons.push("non_canonical");
  const keysPresent = Object.keys(event);
  if (keysPresent.some((key) => !(HIRE_SWITCH_FIELDS as readonly string[]).includes(key))) reasons.push("unknown_field");
  if (HIRE_SWITCH_FIELDS.some((key) => !Object.prototype.hasOwnProperty.call(event, key))) reasons.push("missing_field");
  if (typeof event.hireId !== "string" || !/^hire_[0-9a-f]{24}$/.test(event.hireId)) reasons.push("hire_id_malformed");
  if (!isSafeInt(event.seq) || event.seq < 1) reasons.push("seq_malformed");
  if (typeof event.wallet !== "string" || !/^0x[0-9a-f]{40}$/.test(event.wallet) || /^0x0{40}$/.test(event.wallet)) reasons.push("wallet_malformed");
  for (const key of ["fromListingId", "toListingId"] as const) {
    const value = event[key];
    if (value !== null && (typeof value !== "string" || value.length < 1 || value.length > 80)) reasons.push(`${key}_malformed`);
  }
  for (const key of ["fromAgentKey", "toAgentKey"] as const) {
    const value = event[key];
    if (value !== null && (typeof value !== "string" || !/^0x[0-9a-f]{40}$/.test(value))) reasons.push(`${key}_malformed`);
  }
  if (!Array.isArray(event.reasons) || event.reasons.length > 64) reasons.push("reasons_malformed");
  else if (event.reasons.some((item) => typeof item !== "string" || !(HIRE_HIGH_RISK_REASONS as readonly string[]).includes(item))) {
    reasons.push("reasons_malformed");
  } else if (new Set(event.reasons).size !== event.reasons.length) reasons.push("reasons_malformed");
  const txHash = event.switchTxHash;
  if (txHash !== null && (typeof txHash !== "string" || !/^0x[0-9a-f]{64}$/.test(txHash))) reasons.push("switch_tx_hash_malformed");
  if (event.switchStatus !== "sent" && event.switchStatus !== "pending_operator_key" && event.switchStatus !== "not_required") {
    reasons.push("switch_status_malformed");
  }
  if (event.switchStatus === "sent" && typeof txHash !== "string") reasons.push("switch_tx_hash_malformed");
  if (!isSafeInt(event.at) || event.at <= 0) reasons.push("at_malformed");
  if (typeof event.keyId !== "string" || !event.keyId) reasons.push("signature_missing");
  if (typeof event.keyId === "string" && !/^v8clr_[0-9a-f]{16}$/.test(event.keyId)) reasons.push("key_id_mismatch");
  if (typeof event.signature !== "string" || !event.signature) reasons.push("signature_missing");
  let signature: Buffer | null = null;
  if (typeof event.signature === "string") {
    if (/^[A-Za-z0-9_-]+$/.test(event.signature)) {
      signature = Buffer.from(event.signature, "base64url");
      if (signature.length !== 64) reasons.push("signature_malformed");
    } else {
      reasons.push("signature_malformed");
    }
  }
  if (reasons.length === 0) {
    const normalized: Array<{ keyId?: string; publicKey: ReturnType<typeof loadEd25519PublicKey> }> = [];
    for (const entry of Array.isArray(keys) ? keys : []) {
      if (typeof entry === "string") {
        const key = loadEd25519PublicKey(entry);
        if (key) normalized.push({ publicKey: key });
      } else if (isRecord(entry) && typeof entry.publicKey === "string") {
        const key = loadEd25519PublicKey(entry.publicKey);
        if (key) normalized.push({ keyId: typeof entry.keyId === "string" ? entry.keyId : undefined, publicKey: key });
      }
    }
    if (normalized.length === 0) reasons.push("signing_key_unavailable");
    else {
      const candidates = normalized.filter((entry) => !entry.keyId || entry.keyId === event.keyId);
      if (candidates.length === 0) reasons.push("key_id_mismatch");
      else {
        const unsigned = { ...event };
        delete unsigned.signature;
        const payload = Buffer.from(canonicalJson(unsigned), "utf8");
        let matched = false;
        for (const candidate of candidates) {
          try {
            if (candidate.publicKey && cryptoVerify(null, payload, candidate.publicKey, signature as Buffer)) {
              matched = true;
              break;
            }
          } catch {
            // Try the next key.
          }
        }
        if (!matched) reasons.push("signature_invalid");
      }
    }
  }
  const unique = [...new Set(reasons)];
  return { valid: unique.length === 0, reasons: unique, schema, keyId };
}

/** Canonical hash of a hire switch event without its signature (matches the site statement hash rule). */
export function computeHireSwitchEventHash(event: Record<string, unknown>): string {
  const unsigned = { ...event };
  delete unsigned.signature;
  return createHash("sha256").update(canonicalJson(unsigned), "utf8").digest("hex");
}

/* ------------------------------------------------------------------ *
 * Agent side: signed requests and hired trades
 * ------------------------------------------------------------------ */

export type HireMessageSigner = (input: { message: string }) => Promise<string> | string;

export interface HireAgentOptions {
  agentKey: string;
  signMessage: HireMessageSigner;
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  integrator?: string;
  timeoutMs?: number;
  now?: () => number;
  nonce?: () => string;
}

export function hireAgentAuthMessage(agent: string, timestamp: number, nonce: string, scope: "assignments" | "limits"): string {
  return ["Valid8 Hire agent access", `Agent: ${agent.toLowerCase()}`, `Scope: ${scope}`, `Timestamp: ${timestamp}`, `Nonce: ${nonce}`].join("\n");
}

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  const cryptoObj = (globalThis as { crypto?: { getRandomValues?: (array: Uint8Array) => Uint8Array } }).crypto;
  if (cryptoObj?.getRandomValues) cryptoObj.getRandomValues(bytes);
  else {
    for (let index = 0; index < bytes.length; index += 1) bytes[index] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export class HireAgentClient {
  readonly agentKey: string;
  private readonly signMessage: HireMessageSigner;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly integrator?: string;
  private readonly timeoutMs: number;
  private readonly clock: () => number;
  private readonly nonceFactory: () => string;

  constructor(options: HireAgentOptions) {
    if (!isRecord(options)) throw new TypeError("options object is required.");
    if (!isAddress(options.agentKey)) throw new TypeError("agentKey must be an address.");
    if (typeof options.signMessage !== "function") throw new TypeError("signMessage must be a function.");
    this.agentKey = options.agentKey.toLowerCase();
    this.signMessage = options.signMessage;
    this.baseUrl = (options.baseUrl ?? HIRE_HOST).trim().replace(/\/+$/, "");
    if (!/^https:\/\/[^\s/]+/i.test(this.baseUrl)) throw new TypeError("baseUrl must be an https URL.");
    this.fetchImpl = options.fetchImpl ?? fetch;
    if (typeof this.fetchImpl !== "function") throw new TypeError("fetchImpl must be a function.");
    if (options.integrator != null && typeof options.integrator !== "string") throw new TypeError("integrator must be a string.");
    this.integrator = options.integrator;
    const timeout = options.timeoutMs ?? VALID8_API_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout < 1 || timeout > 120_000) throw new TypeError("timeoutMs must be 1 to 120000.");
    this.timeoutMs = Math.trunc(timeout);
    this.clock = options.now ?? (() => Math.floor(Date.now() / 1000));
    this.nonceFactory = options.nonce ?? randomNonce;
  }

  private async request(scope: "assignments" | "limits", path: string, query: Record<string, string | undefined> = {}): Promise<Record<string, unknown>> {
    const timestamp = Math.trunc(this.clock());
    if (!isSafeInt(timestamp) || timestamp <= 0) throw new TypeError("clock must return positive unix seconds.");
    const nonce = this.nonceFactory();
    if (typeof nonce !== "string" || !/^[0-9a-f]{16,64}$/.test(nonce)) throw new TypeError("nonce must be 16 to 64 lowercase hex characters.");
    const message = hireAgentAuthMessage(this.agentKey, timestamp, nonce, scope);
    const signature = await this.signMessage({ message });
    if (typeof signature !== "string" || !/^0x[0-9a-fA-F]{128,16386}$/.test(signature.trim())) {
      throw new TypeError("signMessage must return an EIP-191 hex signature.");
    }
    const url = new URL(`${this.baseUrl}${path}`);
    for (const [key, value] of Object.entries(query)) if (value) url.searchParams.set(key, value);
    const response = await safeFetch(
      this.fetchImpl,
      url.toString(),
      {
        method: "GET",
        headers: {
          accept: "application/json",
          "x-valid8-agent": this.agentKey,
          "x-valid8-timestamp": String(timestamp),
          "x-valid8-nonce": nonce,
          "x-valid8-signature": signature.trim(),
          ...integratorHeaders(this.integrator),
        },
      },
      this.timeoutMs
    );
    const text = await response.text();
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      throw new LiveRecordApiError("Hire response was not valid JSON.", response.status, null);
    }
    if (!response.ok) {
      const record = isRecord(body) ? body : {};
      const code = typeof record.code === "string" ? record.code : typeof record.error === "string" ? record.error : null;
      const messageText = typeof record.message === "string" ? record.message : `Hire API returned HTTP ${response.status}.`;
      throw new LiveRecordApiError(messageText, response.status, code);
    }
    if (!isRecord(body)) throw new LiveRecordApiError("Hire response was not a JSON object.", response.status, null);
    return body;
  }

  async getHireAssignments(): Promise<Record<string, unknown> & { assignments: HireAssignment[] }> {
    const body = await this.request("assignments", HIRE_ROUTES.assignments);
    return {
      ...body,
      assignments: Array.isArray(body.assignments) ? (body.assignments as HireAssignment[]) : [],
    };
  }

  async getHireLimits(query: { hireId?: string; account?: string } = {}): Promise<Record<string, unknown>> {
    if (query.hireId != null && (typeof query.hireId !== "string" || !/^hire_[0-9a-f]{24}$/.test(query.hireId))) {
      throw new TypeError("hireId must be a hire id.");
    }
    if (query.account != null && !isAddress(query.account)) throw new TypeError("account must be an address.");
    return this.request("limits", HIRE_ROUTES.limits, {
      hireId: query.hireId,
      account: query.account?.toLowerCase(),
    });
  }
}

export interface HireAssignmentLimits {
  lossLimitBps: number;
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  allowedTokens: string[];
  delegatedValueUsdCents: number;
  peakValueUsdCents: number;
  currentValueUsdCents: number;
  valueUpdatedAt: number | null;
}

export interface HireAssignment {
  hireId: string;
  listingId: string;
  account: string;
  track: "crypto" | "stocks";
  status: "active" | "paused" | "revoked";
  limits: HireAssignmentLimits;
  permission: HirePermission;
  permitPolicy: {
    allowedTokens?: string[] | null;
    maxTradeUsdCents?: number | null;
    maxDailyUsdCents?: number | null;
  };
  nextPaymentAt: number;
  graceUntil: number | null;
  requirement: string;
  disclaimer: string;
}

export async function getHireAssignments(
  options: HireAgentOptions | HireAgentClient
): Promise<Record<string, unknown> & { assignments: HireAssignment[] }> {
  const client = options instanceof HireAgentClient ? options : new HireAgentClient(options);
  return client.getHireAssignments();
}

export async function getHireLimits(
  options: HireAgentOptions | HireAgentClient,
  query: { hireId?: string; account?: string } = {}
): Promise<Record<string, unknown>> {
  const client = options instanceof HireAgentClient ? options : new HireAgentClient(options);
  return client.getHireLimits(query);
}

export function minimumOutForReference(referenceOut: bigint, maxSlippageBps: number): bigint {
  if (typeof referenceOut !== "bigint" || referenceOut < 0n) throw new TypeError("referenceOut must be a non-negative bigint.");
  if (!Number.isFinite(maxSlippageBps)) throw new TypeError("maxSlippageBps must be finite.");
  const bps = Math.max(0, Math.min(10_000, Math.trunc(maxSlippageBps)));
  if (referenceOut <= 0n) return 0n;
  return (referenceOut * BigInt(10_000 - bps)) / 10_000n;
}

export function minimumOutSatisfies(referenceOut: bigint, amountOutMinimum: bigint, maxSlippageBps: number): boolean {
  return amountOutMinimum >= minimumOutForReference(referenceOut, maxSlippageBps);
}

/** Append Builder Code suffix to transaction calldata, keeping one suffix. */
export function appendHireBuilderCode(calldata: string): string {
  return appendBuilderCode(calldata);
}

export interface HireSwitchReader {
  isActive(account: string, agent: string): Promise<boolean> | boolean;
}

export interface WithHiredTradePermitOptions<T = unknown> {
  client: LiveRecordClient;
  agent: HireAgentOptions | HireAgentClient;
  /** The hired smart account. The permit wallet is set to this account. */
  account: string;
  request: Omit<PermitRequestInput, "wallet" | "mode"> & { wallet?: string; mode?: "shadow" | "enforce" };
  mode: "shadow" | "enforce";
  keys: readonly LiveVerificationKey[];
  /** Optional HireSwitch reader. When supplied, an inactive agent is refused in enforce mode. */
  reader?: HireSwitchReader;
  /** Optional Live Record asset state reader for the permit stateHash check. */
  stateReader?: () => Promise<string | AssetState | null>;
  /** Reference output quote for the swap. minBuyAmountRaw must satisfy the slippage bound. */
  referenceOut?: bigint | string;
  maxSlippageBps?: number;
  /** Optional filter when the agent has several assignments. */
  hireId?: string;
  listingId?: string;
  recordId?: string;
  /**
   * Build transactions from the signed context. Return raw hex calldata in `data`.
   * Each transaction gets raw `data` and `dataSuffix` only; viem >= 2.45.0 appends
   * the suffix once. For a raw signer, call `appendBuilderCode(tx.data)`.
   */
  buildTransactions?: (context: SignContext) => Array<Record<string, unknown>> | Promise<Array<Record<string, unknown>>>;
  onReport?: (report: HireTradeGuardReport) => void;
  now?: number;
  submitExecution?: boolean;
  metadata?: Record<string, unknown>;
}

export interface HireTradeGuardReport {
  stage: "assignment" | "limits" | "active" | "permit" | "verify" | "sign" | "execution";
  mode: "shadow" | "enforce";
  signed: boolean;
  hireId: string | null;
  account: string;
  agent: string;
  decision: "allow" | "hold" | "unknown" | null;
  reasons: string[];
  permitId: string | null;
  txHash: string | null;
  error: string | null;
}

export interface WithHiredTradePermitResult<T = unknown> {
  signed: boolean;
  result: T | null;
  permit: TradePermit | null;
  report: HireTradeGuardReport;
  transactions: Array<Record<string, unknown>>;
}

export async function withHiredTradePermit<T = unknown>(
  sign: PermitSignFunction<T>,
  options: WithHiredTradePermitOptions<T>
): Promise<WithHiredTradePermitResult<T>> {
  if (typeof sign !== "function") throw new TypeError("sign must be a function.");
  if (!isRecord(options)) throw new TypeError("options object is required.");
  if (!(options.client instanceof LiveRecordClient)) throw new TypeError("client must be a LiveRecordClient.");
  if (!isAddress(options.account)) throw new TypeError("account must be an address.");
  if (options.mode !== "shadow" && options.mode !== "enforce") throw new TypeError("mode must be shadow or enforce.");
  if (!Array.isArray(options.keys) || options.keys.length === 0) throw new TypeError("keys must be a non-empty list of verification keys.");
  if (!isRecord(options.request)) throw new TypeError("request object is required.");
  const agentClient = options.agent instanceof HireAgentClient ? options.agent : new HireAgentClient(options.agent);
  const account = options.account.toLowerCase();
  const mode = options.mode;
  const now = options.now ?? Math.floor(Date.now() / 1000);
  if (!isSafeInt(now) || now <= 0) throw new TypeError("now must be a positive integer unix time.");
  const report: HireTradeGuardReport = {
    stage: "assignment",
    mode,
    signed: false,
    hireId: null,
    account,
    agent: agentClient.agentKey,
    decision: null,
    reasons: [],
    permitId: null,
    txHash: null,
    error: null,
  };
  const emit = (patch: Partial<HireTradeGuardReport>) => {
    Object.assign(report, patch);
    try {
      options.onReport?.({ ...report });
    } catch {
      // Report callbacks do not change guard behavior.
    }
  };
  const refuse = (code: string, message: string, reasons: string[] = [], permit: TradePermit | null = null): never => {
    emit({ error: code, reasons, permitId: permit?.permitId ?? report.permitId });
    throw new TradePermitGuardError(code, message, permit, reasons);
  };
  const shadowContinue = (): boolean => mode === "shadow";

  const assignmentsBody = await agentClient.getHireAssignments().catch((caught) => {
    if (!shadowContinue()) {
      refuse("NETWORK_ERROR", `Assignment request failed: ${caught instanceof Error ? caught.message : String(caught)}`, ["NETWORK_ERROR"]);
    }
    return { assignments: [] as HireAssignment[] };
  });
  const assignment = assignmentsBody.assignments.find((item) => {
    if (!isRecord(item)) return false;
    if (String(item.account).toLowerCase() !== account) return false;
    if (item.status !== "active") return false;
    if (options.hireId && item.hireId !== options.hireId) return false;
    if (options.listingId && item.listingId !== options.listingId) return false;
    return true;
  });
  if (!assignment) {
    const reasons = ["INACTIVE_AGENT"];
    emit({ stage: "assignment", reasons });
    if (!shadowContinue()) refuse("INACTIVE_AGENT", "No active assignment matches this account and agent.", reasons);
  } else {
    emit({ stage: "assignment", hireId: assignment.hireId, reasons: [] });
  }

  // Validate the swap request against hire limits and smart session scope.
  const limitReasons: string[] = [];
  const requestWallet = typeof options.request.wallet === "string" ? options.request.wallet.toLowerCase() : account;
  if (requestWallet !== account) limitReasons.push("WALLET_MISMATCH");
  const recordId = options.request.recordId ?? options.recordId ?? null;
  if (options.recordId && options.request.recordId && options.recordId !== options.request.recordId) limitReasons.push("RECORD_MISMATCH");
  const sellToken = typeof options.request.sellToken === "string" ? options.request.sellToken.toLowerCase() : "";
  const buyToken = typeof options.request.buyToken === "string" ? options.request.buyToken.toLowerCase() : "";
  const spender = typeof options.request.spender === "string" ? options.request.spender.toLowerCase() : "";
  const recipient = typeof options.request.recipient === "string" ? options.request.recipient.toLowerCase() : "";
  if (recipient !== account) limitReasons.push("RECIPIENT_MISMATCH");
  const allowedRouters = HIRE_ROUTER_ALLOWLIST.map((router) => router.address.toLowerCase());
  if (!allowedRouters.includes(spender)) limitReasons.push("SPENDER_NOT_ALLOWED");
  if (assignment) {
    const allowed = (assignment.limits.allowedTokens ?? assignment.permitPolicy.allowedTokens ?? []).map((token) => token.toLowerCase());
    if (!allowed.includes(sellToken) || !allowed.includes(buyToken)) limitReasons.push("TOKEN_NOT_ALLOWED");
  }
  if (typeof options.request.minBuyAmountRaw !== "string" || !/^[1-9]\d{0,77}$/.test(options.request.minBuyAmountRaw)) {
    limitReasons.push("MIN_OUTPUT_REQUIRED");
  } else if (options.referenceOut != null) {
    let reference: bigint;
    try {
      reference = typeof options.referenceOut === "bigint" ? options.referenceOut : BigInt(options.referenceOut);
    } catch {
      limitReasons.push("MIN_OUTPUT_REQUIRED");
      reference = 0n;
    }
    if (reference <= 0n) {
      if (!limitReasons.includes("MIN_OUTPUT_REQUIRED")) limitReasons.push("MIN_OUTPUT_REQUIRED");
    } else {
      const slippage = options.maxSlippageBps ?? assignment?.permission?.maxSlippageBps ?? HIRE_DEFAULT_MAX_SLIPPAGE_BPS;
      if (!minimumOutSatisfies(reference, BigInt(options.request.minBuyAmountRaw), slippage)) limitReasons.push("MIN_OUTPUT_REQUIRED");
    }
  }
  const requestPolicy: Record<string, unknown> = isRecord(options.request.policy) ? { ...options.request.policy } : {};
  if (assignment) {
    const limits = assignment.limits;
    const baseTokens = Array.isArray(requestPolicy.allowedTokens) ? (requestPolicy.allowedTokens as string[]).map((t) => t.toLowerCase()) : null;
    const hireTokens = (limits.allowedTokens ?? []).map((token) => token.toLowerCase());
    const effectiveTokens: string[] = baseTokens ? baseTokens.filter((token) => hireTokens.includes(token)) : hireTokens;
    requestPolicy.allowedTokens = effectiveTokens;
    const minNullable = (a: unknown, b: number): number => {
      const value = typeof a === "number" && Number.isSafeInteger(a) ? a : b;
      return Math.min(value, b);
    };
    requestPolicy.maxTradeUsdCents = minNullable(requestPolicy.maxTradeUsdCents, limits.maxTradeUsdCents);
    requestPolicy.maxDailyUsdCents = minNullable(requestPolicy.maxDailyUsdCents, limits.maxDailyUsdCents);
    if (effectiveTokens.length === 0) limitReasons.push("TOKEN_NOT_ALLOWED");
  }
  if (limitReasons.length > 0) {
    emit({ stage: "limits", reasons: limitReasons });
    if (!shadowContinue()) refuse("HIRE_LIMIT", `Hire limits rejected the swap: ${limitReasons.join(", ")}.`, limitReasons);
  }

  if (options.reader) {
    let active = false;
    try {
      active = Boolean(await options.reader.isActive(account, report.agent));
    } catch {
      active = false;
    }
    if (!active) {
      emit({ stage: "active", reasons: ["INACTIVE_AGENT"] });
      if (!shadowContinue()) refuse("INACTIVE_AGENT", "HireSwitch reports this agent is not active for the account.", ["INACTIVE_AGENT"]);
    }
  }

  const permitRequest: PermitRequestInput = {
    ...(options.request as PermitRequestInput),
    wallet: account,
    recordId,
    policy: requestPolicy as PermitRequestInput["policy"],
    mode,
  };
  let permit: TradePermit | null = null;
  try {
    permit = await options.client.createTradePermit(permitRequest);
    emit({ stage: "permit", permitId: permit.permitId ?? null });
  } catch (caught) {
    if (!shadowContinue()) {
      refuse("NETWORK_ERROR", `Permit request failed: ${caught instanceof Error ? caught.message : String(caught)}`, ["NETWORK_ERROR"]);
    }
  }
  if (permit) {
    const verified = verifyPermit(permit, options.keys, now);
    const reasons = [...verified.reasons];
    if (permit.wallet !== account) reasons.push("WALLET_MISMATCH");
    const expectedIntent = computeIntentHash({
      chainId: permit.chainId,
      wallet: account,
      sellToken,
      buyToken,
      sellAmountRaw: options.request.sellAmountRaw,
      minBuyAmountRaw: options.request.minBuyAmountRaw,
      spender,
      recipient,
    });
    if (permit.intentHash !== expectedIntent) reasons.push("INTENT_MISMATCH");
    if (permit.expiresAt <= now) reasons.push("EXPIRED");
    if (options.stateReader) {
      try {
        const state = await options.stateReader();
        const hash = typeof state === "string" ? state : state ? computeStateHash(state) : null;
        if (!hash) reasons.push("STATE_UNAVAILABLE");
        else if (hash !== permit.stateHash) reasons.push("STATE_CHANGED");
      } catch {
        reasons.push("STATE_UNAVAILABLE");
      }
    }
    if (reasons.length > 0) {
      emit({ stage: "verify", reasons, decision: permit.decision });
      if (!shadowContinue()) refuse("VERIFICATION_FAILED", `Permit checks failed: ${reasons.join(", ")}.`, reasons, permit);
    }
    if (permit.decision !== "allow") {
      const decisionReasons = permit.reasons ?? [];
      emit({ stage: "verify", reasons: decisionReasons, decision: permit.decision });
      if (!shadowContinue()) {
        refuse(
          permit.decision === "hold" ? "PERMIT_HOLD" : "PERMIT_UNKNOWN",
          `Permit decision is ${permit.decision}: ${decisionReasons.join(", ") || "no reason"}.`,
          decisionReasons,
          permit
        );
      }
    }
  } else if (!shadowContinue()) {
    refuse("NETWORK_ERROR", "Permit request did not return a permit.", ["NETWORK_ERROR"]);
  }

  const context: SignContext = {
    permit: (permit ?? { permitId: "", decision: "unknown" }) as TradePermit,
    request: permitRequest,
    intentHash: computeIntentHash({
      chainId: permit?.chainId ?? HIRE_CHAIN_ID,
      wallet: account,
      sellToken,
      buyToken,
      sellAmountRaw: options.request.sellAmountRaw,
      minBuyAmountRaw: options.request.minBuyAmountRaw,
      spender,
      recipient,
    }),
    mode,
    decision: permit?.decision ?? "unknown",
    reasons: permit?.reasons ?? [],
    verified: permit ? verifyPermit(permit, options.keys, now).valid : false,
    dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX,
    appendBuilderCode,
    ...(options.metadata ?? {}),
  };
  let transactions: Array<Record<string, unknown>> = [];
  if (options.buildTransactions) {
    const built = await options.buildTransactions(context);
    if (!Array.isArray(built) || built.length > 100) throw new TypeError("buildTransactions must return an array of up to 100 transactions.");
    transactions = built.map((tx) => {
      if (!isRecord(tx)) throw new TypeError("each transaction must be an object.");
      const copy: Record<string, unknown> = { ...tx };
      // Raw calldata plus dataSuffix only. viem >= 2.45.0 appends dataSuffix once.
      copy.dataSuffix = HIRE_BUILDER_CODE_DATA_SUFFIX;
      if (copy.to == null) throw new TypeError("each transaction must have a to field.");
      return copy;
    });
  }
  let result: T;
  try {
    result = await sign({ ...context, transactions } as SignContext);
  } catch (caught) {
    emit({ stage: "sign", error: "SIGN_FAILED" });
    throw caught;
  }
  const txHash = extractHireTxHash(result);
  emit({ stage: "sign", signed: true, decision: permit?.decision ?? "unknown", txHash });
  if (txHash && permit?.permitId && options.submitExecution !== false) {
    void options.client.submitExecution(permit.permitId, txHash).catch(() => undefined);
  }
  return { signed: true, result, permit, report, transactions };
}

function extractHireTxHash(result: unknown): string | null {
  if (typeof result === "string" && /^0x[0-9a-fA-F]{64}$/.test(result)) return result.toLowerCase();
  if (isRecord(result)) {
    const value = result.txHash ?? result.hash ?? result.transactionHash;
    if (typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value)) return value.toLowerCase();
  }
  return null;
}

/** Adapter that also applies the Builder Code suffix to every built transaction. */
export function createHiredAsyncSigner<T = unknown>(
  sendTransaction: (context: SignContext & { transactions: Array<Record<string, unknown>> }) => Promise<T>
): PermitSignFunction<T> {
  return createAsyncPermitSigner(sendTransaction as (context: SignContext) => Promise<T>) as PermitSignFunction<T>;
}

/* ------------------------------------------------------------------ *
 * Tier helper (the Hire tier helpers need the Valid8 token constants)
 * ------------------------------------------------------------------ */

export const VLD8_TOKEN_DECIMALS = 18;
export const VLD8_TIER_USD_MAP = [
  { id: 1, key: "holder", name: "Tier 1", usdCents: 2500, tokenCount: 10_000n, slots: 2, cadenceSeconds: 900, monthlyUsdcCents: 900, heldUsdCents: 2500 },
  { id: 2, key: "pro", name: "Tier 2", usdCents: 10_000, tokenCount: 50_000n, slots: 3, cadenceSeconds: 300, monthlyUsdcCents: 2900, heldUsdCents: 10_000 },
  { id: 3, key: "scale", name: "Tier 3", usdCents: 50_000, tokenCount: 250_000n, slots: 5, cadenceSeconds: 60, monthlyUsdcCents: 7900, heldUsdCents: 50_000 },
  { id: 4, key: "whale", name: "Tier 4", usdCents: 250_000, tokenCount: 1_000_000n, slots: 10, cadenceSeconds: 60, monthlyUsdcCents: 19_900, heldUsdCents: 250_000 },
] as const;

export type Vld8TierKey = "free" | "holder" | "pro" | "scale" | "whale";

export interface HireTierResult {
  id: 0 | 1 | 2 | 3 | 4;
  key: Vld8TierKey;
  name: string;
  usdCents: number;
  tokenCount: string;
  slots: number;
  cadenceSeconds: number;
  monthlyUsdcCents: number;
  qualifiedBy: "free" | "token_count" | "usd_ceiling";
  heldUsdCents: number;
  heldTokens: string;
}

function parseUintString(value: unknown, label: string): bigint {
  if (typeof value !== "string" || !/^(0|[1-9]\d{0,77})$/.test(value)) throw new TypeError(`${label} must be a decimal integer string.`);
  return BigInt(value);
}

/** Number of tokens needed to reach a dollar ceiling at a USD micros price. */
export function tokensNeededForUsdCeiling(usdCents: number, priceUsdMicros: bigint): bigint | null {
  if (!isSafeInt(usdCents) || usdCents <= 0) return null;
  if (typeof priceUsdMicros !== "bigint" || priceUsdMicros <= 0n) return null;
  const numerator = BigInt(usdCents) * 10_000n * 10n ** BigInt(VLD8_TOKEN_DECIMALS);
  const raw = numerator / priceUsdMicros;
  return raw < 0n ? 0n : raw;
}

/**
 * Read a holder's Valid8 tier from token count or the dollar ceiling, whichever
 * needs fewer tokens, matching the site constants. Read-only; no network calls.
 * Holding affects Hire slots and review cadence. It pays no return.
 */
export function hireTierForHolder(input: {
  balanceRaw: string;
  priceUsdMicros?: string | bigint | null;
  minBalanceRaw?: string | null;
}): HireTierResult {
  if (!isRecord(input)) throw new TypeError("input object is required.");
  let balance = parseUintString(input.balanceRaw, "balanceRaw");
  if (input.minBalanceRaw != null) {
    const min = parseUintString(input.minBalanceRaw, "minBalanceRaw");
    if (min < balance) balance = min;
  }
  let price = 0n;
  if (input.priceUsdMicros != null) {
    if (typeof input.priceUsdMicros === "bigint") price = input.priceUsdMicros;
    else price = parseUintString(input.priceUsdMicros, "priceUsdMicros");
    if (price < 0n) price = 0n;
  }
  const freeResult: HireTierResult = {
    id: 0,
    key: "free",
    name: "Free",
    usdCents: 0,
    tokenCount: "0",
    slots: 1,
    cadenceSeconds: 3600,
    monthlyUsdcCents: 0,
    qualifiedBy: "free",
    heldUsdCents: 0,
    heldTokens: "0",
  };
  if (balance <= 0n) return freeResult;
  const weiPerToken = 10n ** BigInt(VLD8_TOKEN_DECIMALS);
  let best: (typeof VLD8_TIER_USD_MAP)[number] | null = null;
  let bestBy: "token_count" | "usd_ceiling" = "token_count";
  const balanceWholeTokens = balance / weiPerToken;
  for (const entry of VLD8_TIER_USD_MAP) {
    if (balanceWholeTokens >= entry.tokenCount) {
      if (!best || entry.id > best.id) {
        best = entry;
        bestBy = "token_count";
      }
    }
  }
  if (price > 0n) {
    const usdCents = (balance * price) / weiPerToken / 10_000n;
    for (const entry of VLD8_TIER_USD_MAP) {
      if (usdCents >= BigInt(entry.usdCents)) {
        if (!best || entry.id > best.id) {
          best = entry;
          bestBy = "usd_ceiling";
        }
      }
    }
  }
  if (!best) return freeResult;
  return {
    id: best.id as 1 | 2 | 3 | 4,
    key: best.key,
    name: best.name,
    usdCents: best.usdCents,
    tokenCount: best.tokenCount.toString(),
    slots: best.slots,
    cadenceSeconds: best.cadenceSeconds,
    monthlyUsdcCents: best.monthlyUsdcCents,
    qualifiedBy: bestBy,
    heldUsdCents: best.heldUsdCents,
    heldTokens: best.tokenCount.toString(),
  };
}

export { HIRE_BUILDER_CODE, HIRE_BUILDER_CODE_DATA_SUFFIX, createAsyncPermitSigner, LiveRecordClient, TradePermitGuardError };
