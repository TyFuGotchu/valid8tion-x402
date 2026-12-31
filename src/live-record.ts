/**
 * Valid8 Live Record client, offline verification, signer guard and record rule.
 *
 * Every signed object is RFC 8785 canonical JSON with the existing Ed25519
 * receipt key and key id. The schema field stays inside the signed payload.
 * Integers that can exceed 2^53 and all token amounts are decimal strings.
 * Addresses are lowercase. Times are integer unix seconds. Basis points are
 * integers. Signed payloads contain no floats.
 */
import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { canonicalJson, loadEd25519PublicKey } from "./clearance.js";
import { integratorHeaders } from "./attribution.js";
import { VALID8_API_TIMEOUT_MS, safeFetch } from "./safe-fetch.js";

export const LIVE_RECORD_PRODUCT = "Valid8 Live Record";
export const LIVE_RECORD_HOST = "https://valid8tion.xyz";
export const LIVE_RECORD_ALIAS_HOST = "https://quicksilveralgo.com";
export const LIVE_RECORD_CHAIN_ID = 8453;
export const LIVE_RECORD_SPEC_VERSION = "1.0.0";

export const LIVE_RECORD_SCHEMA = "valid8.live-record.v1";
export const LIVE_STATEMENT_SCHEMA = "valid8.live-statement.v1";
export const TRADE_PERMIT_SCHEMA = "valid8.trade-permit.v1";
export const TRADE_EXECUTION_SCHEMA = "valid8.trade-execution.v1";

export const LIVE_RECORD_METHODOLOGY_VERSION = "valid8-live-record-methodology-v1";
export const LIVE_RECORD_METHODOLOGY_HASH = "9668163df3f6cb696cb8f9efee9c5c703a90b4b5f66876566356e7a7ca92ff33";
export const LIVE_RECORD_PERMIT_TTL_SECONDS = 120;
export const LIVE_RECORD_CHALLENGE_TTL_SECONDS = 300;
export const LIVE_RECORD_MAX_PAGE = 100;
export const LIVE_RECORD_MAX_BATCH = 50;

export const LIVE_RECORD_ROUTES = {
  challenge: "/api/v1/records/challenge",
  records: "/api/v1/records",
  record: "/api/v1/records/{recordId}",
  recordByWallet: "/api/v1/records/by-wallet/{wallet}",
  recordClose: "/api/v1/records/{recordId}/close",
  statements: "/api/v1/records/{recordId}/statements",
  ledger: "/api/v1/records/{recordId}/ledger",
  verify: "/api/v1/records/verify",
  batch: "/api/v1/records/batch",
  stocks: "/api/v1/stocks",
  stock: "/api/v1/stocks/{address}",
  offhours: "/api/v1/stocks/offhours",
  permits: "/api/v1/trade-permits",
  permitExecution: "/api/v1/trade-permits/{permitId}/execution",
  discovery: "/.well-known/valid8-live-record.json",
  vectors: "/live-record/vectors.json",
} as const;

export type RecordTrack = "crypto" | "stocks";

export const PERMIT_REASON_CODES = [
  "NOT_LISTED",
  "LOOKALIKE",
  "TRANSFER_PAUSED",
  "POLICY_BLOCKED",
  "POLICY_UNKNOWN",
  "FEED_MISSING",
  "FEED_STALE",
  "ORACLE_PAUSED",
  "CORPORATE_ACTION_PENDING",
  "GAP_EXCEEDED",
  "OFFHOURS_GAP_EXCEEDED",
  "TOKEN_NOT_ALLOWED",
  "SPENDER_NOT_ALLOWED",
  "TRADE_LIMIT",
  "DAILY_LIMIT",
  "RECIPIENT_FLAGGED",
  "DATA_UNAVAILABLE",
  "STATE_CHANGED",
  "EXPIRED",
  "AMOUNT_MISMATCH",
  "RECIPIENT_MISMATCH",
] as const;
export type PermitReasonCode = (typeof PERMIT_REASON_CODES)[number];

export const PERMIT_POLICY_DEFAULTS = {
  allowedTokens: null,
  allowedSpenders: null,
  maxTradeUsdCents: null,
  maxDailyUsdCents: null,
  maxGapBps: null,
  maxOffhoursGapBps: null,
  maxFeedAgeSec: 900,
  holdOnPendingCorporateAction: true,
  holdOnMissingFeed: true,
} as const;

export interface PermitPolicy {
  allowedTokens?: string[] | null;
  allowedSpenders?: string[] | null;
  maxTradeUsdCents?: number | null;
  maxDailyUsdCents?: number | null;
  maxGapBps?: number | null;
  maxOffhoursGapBps?: number | null;
  maxFeedAgeSec?: number | null;
  holdOnPendingCorporateAction?: boolean;
  holdOnMissingFeed?: boolean;
}

export interface LiveRecord {
  schema: typeof LIVE_RECORD_SCHEMA;
  recordId: string;
  chainId: typeof LIVE_RECORD_CHAIN_ID;
  wallet: string;
  agentId: number | null;
  track: RecordTrack;
  name: string;
  startBlock: number;
  startTime: number;
  policyHash: string | null;
  status: "active" | "closed";
  closedBlock: number | null;
  keyId: string;
  signature: string;
}

export interface StatementMetrics {
  fills: number;
  volumeUsdCents: number;
  netPnlUsdCents: number;
  returnBps: number;
  maxDrawdownBps: number;
  benchmarkReturnBps: number | null;
  feesUsdCents: number;
  x402SpendUsdCents: number;
  medianExecCostBps: number | null;
  offhoursFills: number;
  offhoursMedianCostBps: number | null;
  permitsIssued: number;
  permitsMatched: number;
  permitsMismatched: number;
  fillsWithoutPermit: number;
  coverageBps: number;
  excludedFills: number;
}

export interface LiveStatement {
  schema: typeof LIVE_STATEMENT_SCHEMA;
  recordId: string;
  seq: number;
  prevStatementHash: string | null;
  fromBlock: number;
  toBlock: number;
  asOf: number;
  methodologyHash: string;
  ledgerRoot: string;
  metrics: StatementMetrics;
  status: "provisional" | "final";
  keyId: string;
  signature: string;
}

export interface TradePermit {
  schema: typeof TRADE_PERMIT_SCHEMA;
  permitId: string;
  chainId: typeof LIVE_RECORD_CHAIN_ID;
  wallet: string;
  recordId: string | null;
  intentHash: string;
  policyHash: string;
  stateHash: string;
  stateBlock: number;
  decision: "allow" | "hold" | "unknown";
  reasons: PermitReasonCode[];
  mode: "shadow" | "enforce";
  issuedAt: number;
  expiresAt: number;
  /** Optional additive category for forecasting entries and outcomes. */
  category?: "predictions";
  keyId: string;
  signature: string;
}

export interface TradeExecution {
  schema: typeof TRADE_EXECUTION_SCHEMA;
  permitId: string;
  txHash: string;
  block: number;
  result: "matched" | "mismatched" | "late" | "failed";
  reasons: PermitReasonCode[];
  keyId: string;
  signature: string;
}

export interface PermitRequestInput {
  wallet: string;
  recordId?: string | null;
  sellToken: string;
  buyToken: string;
  sellAmountRaw: string;
  minBuyAmountRaw: string;
  spender: string;
  recipient: string;
  policy?: PermitPolicy;
  mode: "shadow" | "enforce";
  paymentRefs?: string[];
  /** Optional additive category. "predictions" records prediction-market entries and outcomes. */
  category?: "predictions";
}

export interface AssetState {
  address: string;
  symbol: string;
  listed: boolean;
  uiMultiplier: string;
  pendingMultiplier: string | null;
  pendingEffectiveAt: number | null;
  pausedFeatures: string[];
  policyIds: string[];
  oraclePaused: boolean;
  feedPriceMicros: string | null;
  feedUpdatedAt: number | null;
  poolPriceMicros: string | null;
  gapBps: number | null;
  session: "open" | "closed" | "unknown";
  asOf: number;
  block: number;
  sourceStale?: boolean;
  policyUnknown?: boolean;
}

export interface LedgerEvent {
  id?: number;
  kind: "fill" | "deposit" | "withdrawal" | "x402" | "fee";
  txHash: string;
  logIndex: number;
  block: number;
  time: number;
  sellToken?: string | null;
  buyToken?: string | null;
  sellAmountRaw?: string | null;
  buyAmountRaw?: string | null;
  valueUsdCents: number;
  portfolioValueUsdCents: number;
  feeUsdCents: number;
  execCostBps: number | null;
  offhours: boolean;
  excluded: boolean;
  permitMatched: boolean;
  permitId?: string | null;
  refPriceMicros?: string | null;
  fillPriceMicros?: string | null;
  provisional?: boolean;
  meta?: Record<string, unknown>;
}

export interface PendingPermitCounts {
  issued: number;
  matched: number;
  mismatched: number;
}

export interface VerificationKey {
  keyId?: string;
  publicKey: string;
}

export type LiveVerificationKey = string | VerificationKey;

export interface VerificationResult {
  valid: boolean;
  reasons: string[];
  schema: string | null;
  keyId: string | null;
}

/* ------------------------------------------------------------------ *
 * Hashing and strict input helpers
 * ------------------------------------------------------------------ */

export function liveRecordCanonicalJson(value: unknown): string {
  return canonicalJson(value);
}

export function liveRecordSha256Hex(value: unknown): string {
  return createHash("sha256").update(canonicalJson(value), "utf8").digest("hex");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isLowerAddress(value: unknown): value is string {
  return typeof value === "string" && /^0x[0-9a-f]{40}$/.test(value) && !/^0x0{40}$/.test(value);
}

function isDecimalUint(value: unknown, maxDigits = 78): value is string {
  return typeof value === "string" && /^(0|[1-9]\d{0,77})$/.test(value) && value.length <= maxDigits;
}

function isHex64(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

function isTxHash(value: unknown): value is string {
  return typeof value === "string" && /^0x[0-9a-f]{64}$/.test(value);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function canonicalValuesOk(value: unknown, depth = 0): boolean {
  if (depth > 32) return false;
  if (value === null) return true;
  const type = typeof value;
  if (type === "string" || type === "boolean") return true;
  if (type === "number") return Number.isSafeInteger(value) && !Object.is(value, -0);
  if (Array.isArray(value)) return value.every((item) => canonicalValuesOk(item, depth + 1));
  if (isPlainObject(value)) {
    return Object.values(value).every((item) => canonicalValuesOk(item, depth + 1));
  }
  return false;
}

const RECORD_FIELDS = [
  "schema",
  "recordId",
  "chainId",
  "wallet",
  "agentId",
  "track",
  "name",
  "startBlock",
  "startTime",
  "policyHash",
  "status",
  "closedBlock",
  "keyId",
  "signature",
] as const;

const METRIC_FIELDS = [
  "fills",
  "volumeUsdCents",
  "netPnlUsdCents",
  "returnBps",
  "maxDrawdownBps",
  "benchmarkReturnBps",
  "feesUsdCents",
  "x402SpendUsdCents",
  "medianExecCostBps",
  "offhoursFills",
  "offhoursMedianCostBps",
  "permitsIssued",
  "permitsMatched",
  "permitsMismatched",
  "fillsWithoutPermit",
  "coverageBps",
  "excludedFills",
] as const;

const STATEMENT_FIELDS = [
  "schema",
  "recordId",
  "seq",
  "prevStatementHash",
  "fromBlock",
  "toBlock",
  "asOf",
  "methodologyHash",
  "ledgerRoot",
  "metrics",
  "status",
  "keyId",
  "signature",
] as const;

const PERMIT_FIELDS = [
  "schema",
  "permitId",
  "chainId",
  "wallet",
  "recordId",
  "intentHash",
  "policyHash",
  "stateHash",
  "stateBlock",
  "decision",
  "reasons",
  "mode",
  "issuedAt",
  "expiresAt",
  "keyId",
  "signature",
] as const;
const PERMIT_OPTIONAL_FIELDS = ["category"] as const;

const EXECUTION_FIELDS = [
  "schema",
  "permitId",
  "txHash",
  "block",
  "result",
  "reasons",
  "keyId",
  "signature",
] as const;

function fieldSetReasons(record: Record<string, unknown>, expected: readonly string[], optional: readonly string[] = []): string[] {
  const reasons: string[] = [];
  const keys = Object.keys(record);
  if (keys.some((key) => !expected.includes(key) && !optional.includes(key))) reasons.push("unknown_field");
  if (expected.some((key) => !Object.prototype.hasOwnProperty.call(record, key))) reasons.push("missing_field");
  return reasons;
}

function reasonCodeListReasons(value: unknown): string[] {
  if (!Array.isArray(value)) return ["reasons_malformed"];
  if (value.length > 64) return ["reasons_malformed"];
  const seen = new Set<string>();
  for (const item of value) {
    if (typeof item !== "string" || !(PERMIT_REASON_CODES as readonly string[]).includes(item)) {
      return ["reasons_malformed"];
    }
    if (seen.has(item)) return ["reasons_malformed"];
    seen.add(item);
  }
  return [];
}

function normalizeKeys(keys: readonly LiveVerificationKey[]): Array<{ keyId?: string; publicKey: KeyObject }> {
  const out: Array<{ keyId?: string; publicKey: KeyObject }> = [];
  if (!Array.isArray(keys)) return out;
  for (const entry of keys) {
    if (typeof entry === "string") {
      const key = loadEd25519PublicKey(entry);
      if (key) out.push({ publicKey: key });
      continue;
    }
    if (!isRecord(entry)) continue;
    if (entry.keyId != null && (typeof entry.keyId !== "string" || !entry.keyId)) continue;
    if (typeof entry.publicKey !== "string") continue;
    const key = loadEd25519PublicKey(entry.publicKey);
    if (key) out.push({ keyId: entry.keyId as string | undefined, publicKey: key });
  }
  return out;
}

function verifySignedObject(
  object: unknown,
  expectedSchema: string,
  keys: readonly LiveVerificationKey[]
): { base: string[]; obj: Record<string, unknown> | null; keyId: string | null; schema: string | null } {
  if (!isRecord(object)) return { base: ["object_malformed"], obj: null, keyId: null, schema: null };
  const schema = typeof object.schema === "string" ? object.schema : null;
  if (schema === null) return { base: ["missing_field"], obj: object, keyId: null, schema };
  if (schema !== expectedSchema) return { base: ["schema_mismatch"], obj: object, keyId: null, schema };
  const reasons: string[] = [];
  if (!canonicalValuesOk(object)) reasons.push("non_canonical");
  if (typeof object.keyId !== "string" || !object.keyId) reasons.push("signature_missing");
  if (typeof object.signature !== "string" || !object.signature) reasons.push("signature_missing");
  if (typeof object.keyId === "string" && !/^v8clr_[0-9a-f]{16}$/.test(object.keyId)) reasons.push("key_id_mismatch");
  let signature: Buffer | null = null;
  if (typeof object.signature === "string" && /^[A-Za-z0-9_-]+$/.test(object.signature)) {
    signature = Buffer.from(object.signature, "base64url");
    if (signature.length !== 64) reasons.push("signature_malformed");
  } else if (typeof object.signature === "string") {
    reasons.push("signature_malformed");
  }
  const normalized = normalizeKeys(keys);
  if (reasons.length === 0) {
    if (normalized.length === 0) {
      reasons.push("signing_key_unavailable");
    } else {
      const candidates = normalized.filter((entry) => !entry.keyId || entry.keyId === object.keyId);
      if (candidates.length === 0) reasons.push("key_id_mismatch");
      else {
        const unsigned = { ...object };
        delete unsigned.signature;
        const payload = Buffer.from(canonicalJson(unsigned), "utf8");
        let matched = false;
        for (const candidate of candidates) {
          try {
            if (cryptoVerify(null, payload, candidate.publicKey, signature as Buffer)) {
              matched = true;
              break;
            }
          } catch {
            // Try the next candidate key.
          }
        }
        if (!matched) reasons.push("signature_invalid");
      }
    }
  }
  return {
    base: reasons,
    obj: object,
    keyId: typeof object.keyId === "string" ? object.keyId : null,
    schema,
  };
}

/* ------------------------------------------------------------------ *
 * Offline verification
 * ------------------------------------------------------------------ */

export function verifyRecord(
  record: unknown,
  keys: readonly LiveVerificationKey[]
): VerificationResult {
  const checked = verifySignedObject(record, LIVE_RECORD_SCHEMA, keys);
  if (!checked.obj || checked.schema !== LIVE_RECORD_SCHEMA) {
    return { valid: false, reasons: checked.base, schema: checked.schema, keyId: checked.keyId };
  }
  const obj = checked.obj;
  const reasons = [...checked.base, ...fieldSetReasons(obj, RECORD_FIELDS)];
  if (typeof obj.recordId !== "string" || !/^rec_[0-9a-f]{24}$/.test(obj.recordId)) reasons.push("record_id_malformed");
  if (obj.chainId !== LIVE_RECORD_CHAIN_ID) reasons.push("chain_id_malformed");
  if (!isLowerAddress(obj.wallet)) reasons.push("wallet_malformed");
  if (obj.agentId !== null && !(isSafeInt(obj.agentId) && obj.agentId >= 0)) reasons.push("agent_id_malformed");
  if (obj.track !== "crypto" && obj.track !== "stocks") reasons.push("track_malformed");
  if (typeof obj.name !== "string" || obj.name.length < 2 || obj.name.length > 48 || !/[A-Za-z0-9]/.test(obj.name) || /[^\x20-\x7e]/.test(obj.name)) {
    reasons.push("name_malformed");
  }
  if (!isSafeInt(obj.startBlock) || obj.startBlock < 0) reasons.push("start_block_malformed");
  if (!isSafeInt(obj.startTime) || obj.startTime <= 0) reasons.push("start_time_malformed");
  if (obj.policyHash !== null && !isHex64(obj.policyHash)) reasons.push("policy_hash_malformed");
  if (obj.status !== "active" && obj.status !== "closed") reasons.push("status_malformed");
  if (obj.closedBlock !== null && !(isSafeInt(obj.closedBlock) && obj.closedBlock >= 0)) reasons.push("closed_block_malformed");
  if (obj.status === "closed" && obj.closedBlock === null) reasons.push("closed_block_malformed");
  if (obj.status === "active" && obj.closedBlock !== null) reasons.push("closed_block_malformed");
  return finalize(reasons, checked.schema, checked.keyId);
}

export function computeStatementHash(statement: Record<string, unknown>): string {
  const unsigned = { ...statement };
  delete unsigned.signature;
  return liveRecordSha256Hex(unsigned);
}

export function verifyStatement(
  statement: unknown,
  keys: readonly LiveVerificationKey[],
  now = Math.floor(Date.now() / 1000)
): VerificationResult {
  void now;
  const checked = verifySignedObject(statement, LIVE_STATEMENT_SCHEMA, keys);
  if (!checked.obj || checked.schema !== LIVE_STATEMENT_SCHEMA) {
    return { valid: false, reasons: checked.base, schema: checked.schema, keyId: checked.keyId };
  }
  const obj = checked.obj;
  const reasons = [...checked.base, ...fieldSetReasons(obj, STATEMENT_FIELDS)];
  if (typeof obj.recordId !== "string" || !/^rec_[0-9a-f]{24}$/.test(obj.recordId)) reasons.push("record_id_malformed");
  if (!isSafeInt(obj.seq) || obj.seq < 1) reasons.push("seq_malformed");
  if (obj.prevStatementHash !== null && !isHex64(obj.prevStatementHash)) reasons.push("prev_statement_hash_malformed");
  if (obj.seq === 1 && obj.prevStatementHash !== null) reasons.push("prev_statement_hash_malformed");
  if (isSafeInt(obj.seq) && obj.seq > 1 && obj.prevStatementHash === null) reasons.push("prev_statement_hash_malformed");
  if (!isSafeInt(obj.fromBlock) || obj.fromBlock < 0) reasons.push("from_block_malformed");
  if (!isSafeInt(obj.toBlock) || obj.toBlock < 0) reasons.push("to_block_malformed");
  if (isSafeInt(obj.fromBlock) && isSafeInt(obj.toBlock) && obj.toBlock < obj.fromBlock) reasons.push("to_block_malformed");
  if (!isSafeInt(obj.asOf) || obj.asOf <= 0) reasons.push("as_of_malformed");
  if (typeof obj.methodologyHash !== "string") reasons.push("methodology_hash_missing");
  else if (obj.methodologyHash !== LIVE_RECORD_METHODOLOGY_HASH) reasons.push("methodology_hash_mismatch");
  if (!isHex64(obj.ledgerRoot)) reasons.push("ledger_root_malformed");
  if (obj.status !== "provisional" && obj.status !== "final") reasons.push("status_malformed");
  const metricsReasons = metricsValueReasons(obj.metrics);
  reasons.push(...metricsReasons);
  return finalize(reasons, checked.schema, checked.keyId);
}

function metricsValueReasons(raw: unknown): string[] {
  if (!isRecord(raw)) return ["metrics_missing"];
  const reasons: string[] = [];
  const keys = Object.keys(raw);
  if (keys.some((key) => !(METRIC_FIELDS as readonly string[]).includes(key))) reasons.push("unknown_field");
  if (METRIC_FIELDS.some((key) => !Object.prototype.hasOwnProperty.call(raw, key))) reasons.push("missing_field");
  const requiredInts = [
    "fills",
    "volumeUsdCents",
    "netPnlUsdCents",
    "returnBps",
    "maxDrawdownBps",
    "feesUsdCents",
    "x402SpendUsdCents",
    "offhoursFills",
    "permitsIssued",
    "permitsMatched",
    "permitsMismatched",
    "fillsWithoutPermit",
    "coverageBps",
    "excludedFills",
  ];
  for (const key of requiredInts) {
    if (!isSafeInt(raw[key])) reasons.push("metrics_malformed");
  }
  const nullableInts = ["benchmarkReturnBps", "medianExecCostBps", "offhoursMedianCostBps"];
  for (const key of nullableInts) {
    if (raw[key] !== null && !isSafeInt(raw[key])) reasons.push("metrics_malformed");
  }
  for (const key of ["volumeUsdCents", "feesUsdCents", "x402SpendUsdCents", "offhoursFills", "permitsIssued", "permitsMatched", "permitsMismatched", "fillsWithoutPermit", "coverageBps", "excludedFills", "fills"]) {
    const value = raw[key];
    if (isSafeInt(value) && value < 0) reasons.push("metrics_malformed");
  }
  if (isSafeInt(raw.maxDrawdownBps) && raw.maxDrawdownBps < 0) reasons.push("metrics_malformed");
  if (isSafeInt(raw.coverageBps) && (raw.coverageBps as number) > 10_000) reasons.push("metrics_malformed");
  return [...new Set(reasons)];
}

export function verifyStatementChain(
  statements: unknown,
  keys: readonly LiveVerificationKey[],
  now = Math.floor(Date.now() / 1000)
): VerificationResult & { verified: number } {
  if (!Array.isArray(statements) || statements.length === 0 || statements.length > 1000) {
    return { valid: false, reasons: ["chain_malformed"], schema: null, keyId: null, verified: 0 };
  }
  const reasons: string[] = [];
  let verified = 0;
  let expectedSeq = 1;
  let previousHash: string | null = null;
  let firstKeyId: string | null = null;
  let schema: string | null = null;
  for (const item of statements) {
    const result = verifyStatement(item, keys, now);
    if (!result.valid) {
      reasons.push(...result.reasons.map((reason) => `statement_${verified + 1}:${reason}`));
    }
    if (!isRecord(item)) {
      reasons.push("chain_malformed");
      break;
    }
    schema = schema ?? result.schema;
    firstKeyId = firstKeyId ?? result.keyId;
    if (item.seq !== expectedSeq) reasons.push("chain_seq");
    if (expectedSeq === 1) {
      if (item.prevStatementHash !== null) reasons.push("prev_hash_mismatch");
    } else if (item.prevStatementHash !== previousHash) {
      reasons.push("prev_hash_mismatch");
    }
    if (typeof item.recordId === "string" && isRecord(statements[0]) && item.recordId !== statements[0].recordId) {
      reasons.push("chain_record_mismatch");
    }
    if (result.valid) verified += 1;
    try {
      previousHash = computeStatementHash(item);
    } catch {
      previousHash = null;
    }
    expectedSeq += 1;
  }
  return { valid: reasons.length === 0 && verified === statements.length, reasons: [...new Set(reasons)], schema, keyId: firstKeyId, verified };
}

export function computeIntentHash(intent: {
  chainId?: number;
  wallet: string;
  sellToken: string;
  buyToken: string;
  sellAmountRaw: string;
  minBuyAmountRaw: string;
  spender: string;
  recipient: string;
}): string {
  return liveRecordSha256Hex({
    chainId: intent.chainId ?? LIVE_RECORD_CHAIN_ID,
    wallet: intent.wallet.toLowerCase(),
    sellToken: intent.sellToken.toLowerCase(),
    buyToken: intent.buyToken.toLowerCase(),
    sellAmountRaw: intent.sellAmountRaw,
    minBuyAmountRaw: intent.minBuyAmountRaw,
    spender: intent.spender.toLowerCase(),
    recipient: intent.recipient.toLowerCase(),
  });
}

export function computePermitPolicyHash(policy?: PermitPolicy | null): string {
  const source = policy ?? {};
  return liveRecordSha256Hex({
    allowedTokens: Array.isArray(source.allowedTokens) ? source.allowedTokens.map((value) => value.toLowerCase()) : null,
    allowedSpenders: Array.isArray(source.allowedSpenders) ? source.allowedSpenders.map((value) => value.toLowerCase()) : null,
    maxTradeUsdCents: source.maxTradeUsdCents ?? null,
    maxDailyUsdCents: source.maxDailyUsdCents ?? null,
    maxGapBps: source.maxGapBps ?? null,
    maxOffhoursGapBps: source.maxOffhoursGapBps ?? null,
    maxFeedAgeSec: source.maxFeedAgeSec ?? 900,
    holdOnPendingCorporateAction: source.holdOnPendingCorporateAction ?? true,
    holdOnMissingFeed: source.holdOnMissingFeed ?? true,
  });
}

export function computeStateHash(state: AssetState): string {
  return liveRecordSha256Hex({
    token: state.address.toLowerCase(),
    uiMultiplier: state.uiMultiplier,
    pendingMultiplier: state.pendingMultiplier,
    pendingEffectiveAt: state.pendingEffectiveAt,
    pausedFeatures: [...state.pausedFeatures].sort(),
    oraclePaused: state.oraclePaused,
    policyIds: [...state.policyIds].map((value) => value.toLowerCase()).sort(),
  });
}

export function verifyPermit(
  permit: unknown,
  keys: readonly LiveVerificationKey[],
  now = Math.floor(Date.now() / 1000)
): VerificationResult {
  const checked = verifySignedObject(permit, TRADE_PERMIT_SCHEMA, keys);
  if (!checked.obj || checked.schema !== TRADE_PERMIT_SCHEMA) {
    return { valid: false, reasons: checked.base, schema: checked.schema, keyId: checked.keyId };
  }
  const obj = checked.obj;
  const reasons = [...checked.base, ...fieldSetReasons(obj, PERMIT_FIELDS, PERMIT_OPTIONAL_FIELDS)];
  if (obj.category !== undefined && obj.category !== "predictions") reasons.push("category_malformed");
  if (typeof obj.permitId !== "string" || !/^pmt_[0-9a-f]{24}$/.test(obj.permitId)) reasons.push("permit_id_malformed");
  if (obj.chainId !== LIVE_RECORD_CHAIN_ID) reasons.push("chain_id_malformed");
  if (!isLowerAddress(obj.wallet)) reasons.push("wallet_malformed");
  if (obj.recordId !== null && (typeof obj.recordId !== "string" || !/^rec_[0-9a-f]{24}$/.test(obj.recordId))) {
    reasons.push("record_id_malformed");
  }
  if (!isHex64(obj.intentHash)) reasons.push("intent_hash_malformed");
  if (!isHex64(obj.policyHash)) reasons.push("policy_hash_malformed");
  if (!isHex64(obj.stateHash)) reasons.push("state_hash_malformed");
  if (!isSafeInt(obj.stateBlock) || obj.stateBlock < 0) reasons.push("state_block_malformed");
  if (!["allow", "hold", "unknown"].includes(String(obj.decision))) reasons.push("decision_malformed");
  reasons.push(...reasonCodeListReasons(obj.reasons));
  if (obj.mode !== "shadow" && obj.mode !== "enforce") reasons.push("mode_malformed");
  if (!isSafeInt(obj.issuedAt) || !isSafeInt(obj.expiresAt) || obj.issuedAt <= 0 || obj.expiresAt <= 0) {
    reasons.push("timestamps_malformed");
  } else if (obj.expiresAt <= obj.issuedAt || obj.expiresAt - obj.issuedAt > LIVE_RECORD_PERMIT_TTL_SECONDS) {
    reasons.push("expiry_malformed");
  }
  if (isSafeInt(obj.expiresAt) && obj.expiresAt <= now) reasons.push("EXPIRED");
  return finalize(reasons, checked.schema, checked.keyId);
}

export function verifyExecution(
  execution: unknown,
  keys: readonly LiveVerificationKey[]
): VerificationResult {
  const checked = verifySignedObject(execution, TRADE_EXECUTION_SCHEMA, keys);
  if (!checked.obj || checked.schema !== TRADE_EXECUTION_SCHEMA) {
    return { valid: false, reasons: checked.base, schema: checked.schema, keyId: checked.keyId };
  }
  const obj = checked.obj;
  const reasons = [...checked.base, ...fieldSetReasons(obj, EXECUTION_FIELDS)];
  if (typeof obj.permitId !== "string" || !/^pmt_[0-9a-f]{24}$/.test(obj.permitId)) reasons.push("permit_id_malformed");
  if (!isTxHash(obj.txHash)) reasons.push("tx_hash_malformed");
  if (!isSafeInt(obj.block) || obj.block < 0) reasons.push("block_malformed");
  if (!["matched", "mismatched", "late", "failed"].includes(String(obj.result))) reasons.push("result_malformed");
  reasons.push(...reasonCodeListReasons(obj.reasons));
  return finalize(reasons, checked.schema, checked.keyId);
}

function finalize(reasons: string[], schema: string | null, keyId: string | null): VerificationResult {
  const unique = [...new Set(reasons)];
  return { valid: unique.length === 0, reasons: unique, schema, keyId };
}

/* ------------------------------------------------------------------ *
 * Ledger root and metrics recomputation
 * ------------------------------------------------------------------ */

function gcd(a: bigint, b: bigint): bigint {
  let x = a < 0n ? -a : a;
  let y = b < 0n ? -b : b;
  while (y !== 0n) {
    const next = x % y;
    x = y;
    y = next;
  }
  return x || 1n;
}

interface Rational {
  num: bigint;
  den: bigint;
}

function reduce(r: Rational): Rational {
  if (r.den < 0n) return { num: -r.num, den: -r.den };
  const factor = gcd(r.num, r.den);
  return { num: r.num / factor, den: r.den / factor };
}
function addRational(a: Rational, b: Rational): Rational {
  return reduce({ num: a.num * b.den + b.num * a.den, den: a.den * b.den });
}
function subRational(a: Rational, b: Rational): Rational {
  return reduce({ num: a.num * b.den - b.num * a.den, den: a.den * b.den });
}
function divRational(a: Rational, b: Rational): Rational {
  if (b.num === 0n) return { num: 0n, den: 1n };
  return reduce({ num: a.num * b.den, den: a.den * b.num });
}
function compareRational(a: Rational, b: Rational): number {
  const left = a.num * b.den;
  const right = b.num * a.den;
  return left < right ? -1 : left > right ? 1 : 0;
}
function roundDiv(num: bigint, den: bigint): bigint {
  if (den === 0n) return 0n;
  const negative = (num < 0n) !== (den < 0n);
  const n = num < 0n ? -num : num;
  const d = den < 0n ? -den : den;
  const q = (n * 2n + d) / (d * 2n);
  return negative ? -q : q;
}
function toBps(ratio: Rational): number {
  const value = roundDiv(ratio.num * 10_000n, ratio.den);
  const limit = 2_000_000_000n;
  return Number(value > limit ? limit : value < -limit ? -limit : value);
}
function medianInt(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return Math.round((sorted[mid - 1] + sorted[mid]) / 2);
}

export function sortLedger(rows: LedgerEvent[]): LedgerEvent[] {
  return [...rows].sort(
    (a, b) => a.block - b.block || a.logIndex - b.logIndex || a.time - b.time || a.kind.localeCompare(b.kind)
  );
}

function ledgerRowReasons(row: LedgerEvent): boolean {
  if (!isRecord(row)) return false;
  const kinds = ["fill", "deposit", "withdrawal", "x402", "fee"];
  if (!kinds.includes(row.kind)) return false;
  if (typeof row.txHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(row.txHash)) return false;
  if (!isSafeInt(row.logIndex) || row.logIndex < 0) return false;
  if (!isSafeInt(row.block) || row.block < 0) return false;
  if (!isSafeInt(row.time) || row.time < 0) return false;
  if (!isSafeInt(row.valueUsdCents)) return false;
  if (!isSafeInt(row.portfolioValueUsdCents) || row.portfolioValueUsdCents < 0) return false;
  if (!isSafeInt(row.feeUsdCents)) return false;
  if (row.execCostBps !== null && !isSafeInt(row.execCostBps)) return false;
  for (const key of ["offhours", "excluded", "permitMatched"]) {
    if (typeof row[key] !== "boolean") return false;
  }
  return true;
}

export function computeLedgerRoot(rows: LedgerEvent[]): string {
  const canonicalRows = sortLedger(rows).map((row) => ({
    kind: row.kind,
    txHash: row.txHash.toLowerCase(),
    logIndex: row.logIndex,
    block: row.block,
    time: row.time,
    sellToken: row.sellToken ? row.sellToken.toLowerCase() : null,
    buyToken: row.buyToken ? row.buyToken.toLowerCase() : null,
    sellAmountRaw: row.sellAmountRaw ?? null,
    buyAmountRaw: row.buyAmountRaw ?? null,
    valueUsdCents: row.valueUsdCents,
    portfolioValueUsdCents: row.portfolioValueUsdCents,
    feeUsdCents: row.feeUsdCents,
    execCostBps: row.execCostBps,
    offhours: row.offhours,
    excluded: row.excluded,
    permitMatched: row.permitMatched,
    refPriceMicros: row.refPriceMicros ?? null,
    fillPriceMicros: row.fillPriceMicros ?? null,
  }));
  return liveRecordSha256Hex(canonicalRows);
}

export interface VerifyLedgerRootResult {
  valid: boolean;
  reasons: string[];
  ledgerRoot: string | null;
  expected: string | null;
}

export function verifyLedgerRoot(
  ledger: LedgerEvent[] | { rows?: LedgerEvent[]; ledgerRoot?: string } | null,
  expectedRoot?: string | null
): VerifyLedgerRootResult {
  let rows: unknown;
  let expected: string | null = typeof expectedRoot === "string" ? expectedRoot : null;
  if (Array.isArray(ledger)) {
    rows = ledger;
  } else if (isRecord(ledger)) {
    rows = ledger.rows;
    if (expected == null && typeof ledger.ledgerRoot === "string") expected = ledger.ledgerRoot;
  } else {
    rows = ledger;
  }
  if (!Array.isArray(rows) || rows.length > 100_000 || rows.some((row) => !ledgerRowReasons(row as LedgerEvent))) {
    return { valid: false, reasons: ["ledger_malformed"], ledgerRoot: null, expected };
  }
  const root = computeLedgerRoot(rows as LedgerEvent[]);
  if (expected == null) return { valid: false, reasons: ["ledger_root_missing"], ledgerRoot: root, expected: null };
  if (!isHex64(expected)) return { valid: false, reasons: ["ledger_root_malformed"], ledgerRoot: root, expected };
  if (root !== expected) return { valid: false, reasons: ["ledger_root_mismatch"], ledgerRoot: root, expected };
  return { valid: true, reasons: [], ledgerRoot: root, expected };
}

export function computeTimeWeightedReturn(rows: LedgerEvent[], startValueUsdCents: number): {
  returnBps: number;
  maxDrawdownBps: number;
} {
  const ordered = sortLedger(rows).filter((row) => !row.excluded && (row.kind !== "fee" || row.valueUsdCents > 0));
  let units: Rational = { num: 1n, den: 1n };
  let nav: Rational | null = null;
  let startNav: Rational | null = null;
  let peak: Rational | null = null;
  let maxDrawdownBps = 0;
  if (startValueUsdCents > 0) {
    nav = { num: BigInt(startValueUsdCents), den: 1n };
    startNav = nav;
    peak = nav;
  }
  for (const row of ordered) {
    const flow = row.kind === "deposit" ? row.valueUsdCents : row.kind === "withdrawal" ? -row.valueUsdCents : 0;
    const value = row.portfolioValueUsdCents;
    if (!Number.isFinite(value) || value < 0) continue;
    if (nav == null || startNav == null) {
      if (value <= 0) continue;
      nav = { num: BigInt(value), den: 1n };
      startNav = nav;
      peak = nav;
      units = { num: 1n, den: 1n };
      continue;
    }
    if (flow !== 0) {
      const flowUnits = divRational({ num: BigInt(flow), den: 1n }, nav);
      const nextUnits = addRational(units, flowUnits);
      if (nextUnits.num > 0n) units = nextUnits;
    }
    const nextNav = units.num === 0n ? nav : divRational({ num: BigInt(value), den: 1n }, units);
    nav = nextNav;
    if (peak == null || compareRational(nav, peak) > 0) peak = nav;
    if (peak && compareRational(nav, peak) < 0) {
      const drawdown = divRational(subRational(peak, nav), peak);
      const bps = toBps(drawdown);
      if (bps > maxDrawdownBps) maxDrawdownBps = bps;
    }
  }
  const returnBps = startNav && nav && startNav.num > 0n ? toBps(divRational(subRational(nav, startNav), startNav)) : 0;
  return { returnBps, maxDrawdownBps };
}

export interface RecomputeMetricsOptions {
  startValueUsdCents?: number;
  permits?: PendingPermitCounts;
  benchmark?: { startPriceMicros: string; endPriceMicros: string } | null;
}

export function recomputeMetrics(
  ledger: LedgerEvent[] | { rows?: LedgerEvent[] } | null,
  options: RecomputeMetricsOptions = {}
): StatementMetrics {
  const rows = Array.isArray(ledger) ? ledger : isRecord(ledger) && Array.isArray(ledger.rows) ? (ledger.rows as LedgerEvent[]) : null;
  if (!rows || rows.length > 100_000 || rows.some((row) => !ledgerRowReasons(row))) {
    throw new TypeError("ledger must be an array of valid ledger rows.");
  }
  const startValue = options.startValueUsdCents ?? 0;
  if (!isSafeInt(startValue) || startValue < 0) throw new TypeError("startValueUsdCents must be a non-negative safe integer.");
  const permits = options.permits ?? { issued: 0, matched: 0, mismatched: 0 };
  if (!isRecord(permits) || !isSafeInt(permits.issued) || !isSafeInt(permits.matched) || !isSafeInt(permits.mismatched)) {
    throw new TypeError("permits must contain integer issued, matched and mismatched counts.");
  }
  const ordered = sortLedger(rows);
  const fills = ordered.filter((row) => row.kind === "fill");
  const includedFills = fills.filter((row) => !row.excluded);
  const volumeUsdCents = includedFills.reduce((sum, row) => sum + Math.max(0, Math.trunc(row.valueUsdCents)), 0);
  const feesUsdCents = includedFills.reduce((sum, row) => sum + Math.max(0, Math.trunc(row.feeUsdCents)), 0);
  const x402SpendUsdCents = ordered
    .filter((row) => row.kind === "x402")
    .reduce((sum, row) => sum + Math.max(0, Math.trunc(row.valueUsdCents)), 0);
  const deposits = ordered.filter((row) => row.kind === "deposit").reduce((sum, row) => sum + Math.trunc(row.valueUsdCents), 0);
  const withdrawals = ordered.filter((row) => row.kind === "withdrawal").reduce((sum, row) => sum + Math.trunc(row.valueUsdCents), 0);
  const lastValue = ordered.length > 0 ? ordered[ordered.length - 1].portfolioValueUsdCents : startValue;
  const netPnlUsdCents = lastValue - startValue - deposits + withdrawals;
  const { returnBps, maxDrawdownBps } = computeTimeWeightedReturn(ordered, startValue);
  const execCosts = includedFills.filter((row) => row.execCostBps != null).map((row) => row.execCostBps as number);
  const offhoursFills = includedFills.filter((row) => row.offhours);
  const offhoursCosts = offhoursFills.filter((row) => row.execCostBps != null).map((row) => row.execCostBps as number);
  const excludedFills = fills.length - includedFills.length;
  const coverageBps = fills.length === 0 ? 10_000 : Math.round((includedFills.length * 10_000) / fills.length);
  const permitsIssued = Math.max(0, Math.trunc(permits.issued));
  const permitsMatched = Math.max(0, Math.trunc(permits.matched));
  const permitsMismatched = Math.max(0, Math.trunc(permits.mismatched));
  const fillsWithoutPermit = includedFills.filter((row) => !row.permitMatched).length;
  let benchmarkReturnBps: number | null = null;
  if (options.benchmark && options.benchmark.startPriceMicros && options.benchmark.endPriceMicros) {
    try {
      const start = BigInt(options.benchmark.startPriceMicros);
      const end = BigInt(options.benchmark.endPriceMicros);
      if (start > 0n) benchmarkReturnBps = toBps(divRational({ num: end - start, den: 1n }, { num: start, den: 1n }));
    } catch {
      benchmarkReturnBps = null;
    }
  }
  return {
    fills: includedFills.length,
    volumeUsdCents,
    netPnlUsdCents,
    returnBps,
    maxDrawdownBps,
    benchmarkReturnBps,
    feesUsdCents,
    x402SpendUsdCents,
    medianExecCostBps: medianInt(execCosts),
    offhoursFills: offhoursFills.length,
    offhoursMedianCostBps: medianInt(offhoursCosts),
    permitsIssued,
    permitsMatched,
    permitsMismatched,
    fillsWithoutPermit,
    coverageBps,
    excludedFills,
  };
}

/* ------------------------------------------------------------------ *
 * Record rule (caller configured, no ranking opinion)
 * ------------------------------------------------------------------ */

export interface RecordRequirements {
  minDays?: number;
  recordStartTime?: number;
  minFills?: number;
  minCoverageBps?: number;
  maxDrawdownBps?: number;
  maxMedianExecCostBps?: number;
  maxPermitMismatches?: number;
  maxFillsWithoutPermit?: number;
  maxExcludedFills?: number;
}

export interface EvaluateRecordResult {
  pass: boolean;
  reasons: string[];
  metrics: StatementMetrics;
  ageDays: number | null;
}

export function evaluateRecord(
  statement: Pick<LiveStatement, "metrics"> | Record<string, unknown>,
  requirements: RecordRequirements
): EvaluateRecordResult {
  const rawStatement = statement as unknown;
  if (!isRecord(rawStatement) || !isRecord(rawStatement.metrics)) {
    throw new TypeError("statement with metrics is required.");
  }
  if (typeof requirements !== "object" || requirements === null || Array.isArray(requirements)) {
    throw new TypeError("requirements object is required.");
  }
  const metricReasons = metricsValueReasons(rawStatement.metrics);
  if (metricReasons.length > 0) throw new TypeError("statement metrics are not valid.");
  const metrics = rawStatement.metrics as unknown as StatementMetrics;
  const statementAsOf = rawStatement.asOf;
  const checks: Array<[keyof RecordRequirements, number | undefined]> = [
    ["minDays", requirements.minDays],
    ["recordStartTime", requirements.recordStartTime],
    ["minFills", requirements.minFills],
    ["minCoverageBps", requirements.minCoverageBps],
    ["maxDrawdownBps", requirements.maxDrawdownBps],
    ["maxMedianExecCostBps", requirements.maxMedianExecCostBps],
    ["maxPermitMismatches", requirements.maxPermitMismatches],
    ["maxFillsWithoutPermit", requirements.maxFillsWithoutPermit],
    ["maxExcludedFills", requirements.maxExcludedFills],
  ];
  for (const [name, value] of checks) {
    if (value == null) continue;
    if (!isSafeInt(value) || value < 0) throw new TypeError(`${name} must be a non-negative safe integer.`);
  }
  const reasons: string[] = [];
  let ageDays: number | null = null;
  if (requirements.minDays != null) {
    const start = requirements.recordStartTime;
    const asOf = statementAsOf;
    if (!isSafeInt(start) || !isSafeInt(asOf) || asOf < start) {
      reasons.push("MIN_DAYS");
    } else {
      ageDays = Math.floor((asOf - start) / 86_400);
      if (ageDays < requirements.minDays) reasons.push("MIN_DAYS");
    }
  }
  if (requirements.minFills != null && metrics.fills < requirements.minFills) reasons.push("MIN_FILLS");
  if (requirements.minCoverageBps != null && metrics.coverageBps < requirements.minCoverageBps) reasons.push("MIN_COVERAGE");
  if (requirements.maxDrawdownBps != null && metrics.maxDrawdownBps > requirements.maxDrawdownBps) reasons.push("MAX_DRAWDOWN");
  if (requirements.maxMedianExecCostBps != null) {
    if (metrics.medianExecCostBps == null) reasons.push("EXEC_COST_MISSING");
    else if (metrics.medianExecCostBps > requirements.maxMedianExecCostBps) reasons.push("MAX_EXEC_COST");
  }
  if (requirements.maxPermitMismatches != null && metrics.permitsMismatched > requirements.maxPermitMismatches) {
    reasons.push("PERMIT_MISMATCHES");
  }
  if (requirements.maxFillsWithoutPermit != null && metrics.fillsWithoutPermit > requirements.maxFillsWithoutPermit) {
    reasons.push("FILLS_WITHOUT_PERMIT");
  }
  if (requirements.maxExcludedFills != null && metrics.excludedFills > requirements.maxExcludedFills) {
    reasons.push("EXCLUDED_FILLS");
  }
  return { pass: reasons.length === 0, reasons, metrics, ageDays };
}

/* ------------------------------------------------------------------ *
 * Client for every Live Record route
 * ------------------------------------------------------------------ */

export interface LiveRecordClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
  integrator?: string;
  timeoutMs?: number;
  maxRetries?: number;
  retryDelayMs?: number;
  /** Optional x402 payment hook that adds payment and returns the paid response. */
  paidFetch?: (url: string, init: RequestInit) => Promise<Response>;
  /** Optional cap on total USDC atomic units spent by this client on paid routes. */
  spendLimitAtomic?: string | bigint;
}

export class LiveRecordApiError extends Error {
  readonly status: number;
  readonly code: string | null;
  constructor(message: string, status: number, code: string | null) {
    super(message);
    this.name = "LiveRecordApiError";
    this.status = status;
    this.code = code;
  }
}

const PAID_ROUTE_COST_ATOMIC: Record<string, bigint> = {
  permits: 5_000n,
  batch: 250_000n,
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function cleanBase(value: unknown): string {
  if (typeof value !== "string" || !value.trim()) return LIVE_RECORD_HOST;
  const trimmed = value.trim().replace(/\/+$/, "");
  if (!/^https:\/\/[^\s/]+/i.test(trimmed)) throw new TypeError("baseUrl must be an https URL.");
  return trimmed;
}

export class LiveRecordClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly integrator?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly retryDelayMs: number;
  private readonly paidFetch?: (url: string, init: RequestInit) => Promise<Response>;
  private readonly spendLimitAtomic: bigint | null;
  private spentAtomic = 0n;

  constructor(options: LiveRecordClientOptions = {}) {
    if (typeof options !== "object" || options === null || Array.isArray(options)) throw new TypeError("options object is required.");
    this.baseUrl = cleanBase(options.baseUrl);
    this.fetchImpl = options.fetchImpl ?? fetch;
    if (typeof this.fetchImpl !== "function") throw new TypeError("fetchImpl must be a function.");
    if (options.integrator != null && typeof options.integrator !== "string") throw new TypeError("integrator must be a string.");
    this.integrator = options.integrator ?? undefined;
    const timeout = options.timeoutMs ?? VALID8_API_TIMEOUT_MS;
    if (!Number.isFinite(timeout) || timeout < 1 || timeout > 120_000) throw new TypeError("timeoutMs must be 1 to 120000.");
    this.timeoutMs = Math.trunc(timeout);
    const retries = options.maxRetries ?? 2;
    if (!Number.isInteger(retries) || retries < 0 || retries > 5) throw new TypeError("maxRetries must be 0 to 5.");
    this.maxRetries = retries;
    const delay = options.retryDelayMs ?? 150;
    if (!Number.isFinite(delay) || delay < 0 || delay > 10_000) throw new TypeError("retryDelayMs must be 0 to 10000.");
    this.retryDelayMs = Math.trunc(delay);
    if (options.paidFetch != null && typeof options.paidFetch !== "function") throw new TypeError("paidFetch must be a function.");
    this.paidFetch = options.paidFetch;
    if (options.spendLimitAtomic != null) {
      if (typeof options.spendLimitAtomic === "bigint") this.spendLimitAtomic = options.spendLimitAtomic;
      else if (typeof options.spendLimitAtomic === "string" && /^\d{1,78}$/.test(options.spendLimitAtomic)) {
        this.spendLimitAtomic = BigInt(options.spendLimitAtomic);
      } else {
        throw new TypeError("spendLimitAtomic must be a decimal integer string or bigint.");
      }
      if (this.spendLimitAtomic < 0n) throw new TypeError("spendLimitAtomic must be non-negative.");
    } else {
      this.spendLimitAtomic = null;
    }
  }

  get spentUsdcAtomic(): bigint {
    return this.spentAtomic;
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    return { accept: "application/json", ...integratorHeaders(this.integrator), ...extra };
  }

  private async request(
    method: "GET" | "POST",
    path: string,
    options: { query?: Record<string, unknown>; body?: unknown; paid?: keyof typeof PAID_ROUTE_COST_ATOMIC; idempotent?: boolean } = {}
  ): Promise<Record<string, unknown>> {
    const url = new URL(`${this.baseUrl}${path}`);
    if (options.query) {
      for (const [key, value] of Object.entries(options.query)) {
        if (value === undefined || value === null || value === "") continue;
        if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError(`${key} must be finite.`);
        url.searchParams.set(key, String(value));
      }
    }
    const init: RequestInit = {
      method,
      headers: this.headers(options.body !== undefined ? { "content-type": "application/json" } : {}),
      ...(options.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
    };
    let cost = 0n;
    if (options.paid) {
      cost = PAID_ROUTE_COST_ATOMIC[options.paid];
      if (this.spendLimitAtomic != null && this.spentAtomic + cost > this.spendLimitAtomic) {
        throw new LiveRecordApiError("Client spend limit would be exceeded.", 402, "SPEND_LIMIT");
      }
    }
    const retries = method === "GET" ? this.maxRetries : options.idempotent ? this.maxRetries : 0;
    let lastError: unknown = null;
    for (let attempt = 0; attempt <= retries; attempt += 1) {
      try {
        const response = options.paid && this.paidFetch
          ? await this.paidFetch(url.toString(), init)
          : await safeFetch(this.fetchImpl, url.toString(), init, this.timeoutMs);
        if (response.status >= 500 && attempt < retries) {
          await sleep(this.retryDelayMs * (attempt + 1));
          continue;
        }
        if (response.status >= 500 && method === "GET" && attempt < retries) continue;
        const text = await response.text();
        let body: unknown = null;
        try {
          body = text ? JSON.parse(text) : null;
        } catch {
          throw new LiveRecordApiError("Response was not valid JSON.", response.status, null);
        }
        if (!response.ok) {
          const record = isRecord(body) ? body : {};
          const code = typeof record.code === "string" ? record.code : typeof record.error === "string" ? record.error : null;
          const message = typeof record.message === "string" ? record.message : `Live Record API returned HTTP ${response.status}.`;
          throw new LiveRecordApiError(message, response.status, code);
        }
        if (!isRecord(body)) throw new LiveRecordApiError("Response was not a JSON object.", response.status, null);
        if (options.paid) this.spentAtomic += cost;
        return body;
      } catch (caught) {
        if (caught instanceof LiveRecordApiError && caught.status < 500) throw caught;
        lastError = caught;
        if (attempt < retries && method === "GET") {
          await sleep(this.retryDelayMs * (attempt + 1));
          continue;
        }
        throw caught;
      }
    }
    throw lastError instanceof Error ? lastError : new LiveRecordApiError("Live Record request failed.", 0, null);
  }

  async getDiscovery(): Promise<Record<string, unknown>> {
    return this.request("GET", LIVE_RECORD_ROUTES.discovery);
  }

  /** Fetch the published Ed25519 keys for offline verification. */
  async getVerificationKeys(): Promise<VerificationKey[]> {
    const discovery = await this.getDiscovery();
    const signing = isRecord(discovery.signing) ? discovery.signing : null;
    const keys = signing && Array.isArray(signing.keys) ? signing.keys : [];
    const out: VerificationKey[] = [];
    for (const item of keys) {
      if (!isRecord(item)) continue;
      if (typeof item.keyId !== "string" || typeof item.publicKeyBase64Url !== "string") continue;
      out.push({ keyId: item.keyId, publicKey: item.publicKeyBase64Url });
    }
    return out;
  }

  async createChallenge(body: { wallet: string; action?: "register" | "close"; track?: RecordTrack; name?: string; recordId?: string }): Promise<Record<string, unknown>> {
    return this.request("POST", LIVE_RECORD_ROUTES.challenge, { body });
  }

  async registerRecord(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request("POST", LIVE_RECORD_ROUTES.records, { body });
  }

  async listRecords(query: { track?: RecordTrack; minDays?: number; minFills?: number; cursor?: string; limit?: number } = {}): Promise<{ records: unknown[]; nextCursor: string | null; [key: string]: unknown }> {
    const body = await this.request("GET", LIVE_RECORD_ROUTES.records, { query });
    return { ...body, records: Array.isArray(body.records) ? body.records : [], nextCursor: typeof body.nextCursor === "string" ? body.nextCursor : null };
  }

  /** Tokenized Stocks view: sends the site query track=stocks. */
  async listTokenizedStocks(query: { minDays?: number; minFills?: number; cursor?: string; limit?: number } = {}): Promise<{ records: unknown[]; nextCursor: string | null; [key: string]: unknown }> {
    return this.listRecords({ ...query, track: "stocks" });
  }

  /** Prediction entries: issues a permit with category=predictions. */
  async requestPredictionPermit(request: Omit<PermitRequestInput, "category">): Promise<TradePermit> {
    return this.createTradePermit({ ...request, category: "predictions" });
  }

  /** Vault deposit flows: reads the ledger page and keeps deposit and withdrawal rows. */
  async getVaultDepositFlows(recordId: string, query: { cursor?: string; limit?: number } = {}): Promise<{ rows: LedgerEvent[]; nextCursor: string | null }> {
    const page = await this.getLedger(recordId, query);
    return { ...page, rows: filterVaultDepositFlows(page.rows) };
  }

  async getRecord(recordId: string): Promise<Record<string, unknown>> {
    assertRecordId(recordId);
    return this.request("GET", `/api/v1/records/${recordId}`);
  }

  async getRecordByWallet(wallet: string): Promise<Record<string, unknown>> {
    if (!/^0x[0-9a-fA-F]{40}$/.test(wallet)) throw new TypeError("wallet must be an address.");
    return this.request("GET", `/api/v1/records/by-wallet/${wallet.toLowerCase()}`);
  }

  async closeRecord(recordId: string, body: { wallet: string; signature: string; nonce: string }): Promise<Record<string, unknown>> {
    assertRecordId(recordId);
    return this.request("POST", `/api/v1/records/${recordId}/close`, { body });
  }

  async listStatements(recordId: string, query: { cursor?: string; limit?: number } = {}): Promise<{ statements: unknown[]; nextCursor: string | null }> {
    assertRecordId(recordId);
    const body = await this.request("GET", `/api/v1/records/${recordId}/statements`, { query });
    return { statements: Array.isArray(body.statements) ? body.statements : [], nextCursor: typeof body.nextCursor === "string" ? body.nextCursor : null };
  }

  async getLedger(recordId: string, query: { cursor?: string; limit?: number } = {}): Promise<{ rows: LedgerEvent[]; nextCursor: string | null }> {
    assertRecordId(recordId);
    const body = await this.request("GET", `/api/v1/records/${recordId}/ledger`, { query });
    return { rows: Array.isArray(body.rows) ? (body.rows as LedgerEvent[]) : [], nextCursor: typeof body.nextCursor === "string" ? body.nextCursor : null };
  }

  async verify(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request("POST", LIVE_RECORD_ROUTES.verify, { body });
  }

  async listStocks(): Promise<Record<string, unknown>> {
    return this.request("GET", LIVE_RECORD_ROUTES.stocks);
  }

  async getStock(address: string): Promise<Record<string, unknown>> {
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) throw new TypeError("address must be an address.");
    return this.request("GET", `/api/v1/stocks/${address.toLowerCase()}`);
  }

  async getOffhours(query: { address?: string; window?: string } = {}): Promise<Record<string, unknown>> {
    return this.request("GET", LIVE_RECORD_ROUTES.offhours, { query });
  }

  async createTradePermit(body: PermitRequestInput): Promise<TradePermit> {
    const response = await this.request("POST", LIVE_RECORD_ROUTES.permits, { body, paid: "permits", idempotent: false });
    if (!isRecord(response.permit)) throw new LiveRecordApiError("Permit response was malformed.", 200, null);
    return response.permit as unknown as TradePermit;
  }

  async submitExecution(permitId: string, txHash: string): Promise<TradeExecution> {
    if (!/^pmt_[0-9a-f]{24}$/.test(permitId)) throw new TypeError("permitId must be a permit id.");
    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) throw new TypeError("txHash must be a transaction hash.");
    const response = await this.request("POST", `/api/v1/trade-permits/${permitId}/execution`, { body: { txHash: txHash.toLowerCase() } });
    if (!isRecord(response.execution)) throw new LiveRecordApiError("Execution response was malformed.", 200, null);
    return response.execution as unknown as TradeExecution;
  }

  async batchRecords(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.request("POST", LIVE_RECORD_ROUTES.batch, { body, paid: "batch" });
  }

  /** Page through records with a bounded cursor loop. */
  async *iterateRecords(query: { track?: RecordTrack; minDays?: number; minFills?: number; limit?: number } = {}): AsyncGenerator<unknown, void, void> {
    let cursor: string | undefined = undefined;
    const seen = new Set<string>();
    for (let page = 0; page < 1000; page += 1) {
      const result = await this.listRecords({ ...query, ...(cursor ? { cursor } : {}) });
      for (const record of result.records) yield record;
      const next = result.nextCursor;
      if (!next || seen.has(next)) return;
      seen.add(next);
      cursor = next;
    }
    throw new LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT");
  }

  async *iterateStatements(recordId: string, limit?: number): AsyncGenerator<unknown, void, void> {
    let cursor: string | undefined = undefined;
    const seen = new Set<string>();
    for (let page = 0; page < 1000; page += 1) {
      const result = await this.listStatements(recordId, { ...(cursor ? { cursor } : {}), ...(limit ? { limit } : {}) });
      for (const statement of result.statements) yield statement;
      const next = result.nextCursor;
      if (!next || seen.has(next)) return;
      seen.add(next);
      cursor = next;
    }
    throw new LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT");
  }

  async *iterateLedger(recordId: string, limit?: number): AsyncGenerator<LedgerEvent, void, void> {
    let cursor: string | undefined = undefined;
    const seen = new Set<string>();
    for (let page = 0; page < 1000; page += 1) {
      const result = await this.getLedger(recordId, { ...(cursor ? { cursor } : {}), ...(limit ? { limit } : {}) });
      for (const row of result.rows) yield row;
      const next = result.nextCursor;
      if (!next || seen.has(next)) return;
      seen.add(next);
      cursor = next;
    }
    throw new LiveRecordApiError("Pagination limit reached.", 200, "PAGINATION_LIMIT");
  }
}

function assertRecordId(value: unknown): asserts value is string {
  if (typeof value !== "string" || !/^rec_[0-9a-f]{24}$/.test(value)) throw new TypeError("recordId must be a record id.");
}

/* ------------------------------------------------------------------ *
 * Signer guard
 * ------------------------------------------------------------------ */

export class TradePermitGuardError extends Error {
  readonly code: string;
  readonly permitsSigned: boolean;
  readonly permit: TradePermit | null;
  readonly reasons: string[];
  constructor(code: string, message: string, permit: TradePermit | null, reasons: string[] = []) {
    super(message);
    this.name = "TradePermitGuardError";
    this.code = code;
    this.permitsSigned = false;
    this.permit = permit;
    this.reasons = reasons;
  }
}

export interface TradePermitGuardReport {
  stage: "request" | "verify" | "decision" | "state" | "sign" | "execution";
  mode: "shadow" | "enforce";
  signed: boolean;
  decision: "allow" | "hold" | "unknown" | null;
  reasons: string[];
  permitId: string | null;
  txHash: string | null;
  error: string | null;
}

export interface SignContext {
  permit: TradePermit;
  request: PermitRequestInput;
  intentHash: string;
  mode: "shadow" | "enforce";
  decision: "allow" | "hold" | "unknown";
  reasons: PermitReasonCode[];
  verified: boolean;
  /** Builder Code suffix for transactions built by the signer. */
  dataSuffix: string;
  appendBuilderCode: (data: string) => string;
}

export type PermitSignFunction<T = unknown> = (context: SignContext) => Promise<T>;

export interface WithTradePermitOptions<T = unknown> {
  client: LiveRecordClient;
  request: PermitRequestInput;
  keys: readonly LiveVerificationKey[];
  now?: number;
  /** Optional state reader returning the current state hash for the permit's token/record. */
  stateReader?: () => Promise<string | AssetState | null>;
  submitExecution?: boolean;
  onReport?: (report: TradePermitGuardReport) => void;
  /** Extra fields passed through to the sign context for the caller's adapter. */
  metadata?: Record<string, unknown>;
  sign?: PermitSignFunction<T>;
}

export interface WithTradePermitResult<T = unknown> {
  signed: boolean;
  result: T | null;
  permit: TradePermit | null;
  report: TradePermitGuardReport;
}

function validatePermitRequest(request: unknown): PermitRequestInput {
  if (!isRecord(request)) throw new TypeError("request object is required.");
  for (const key of ["wallet", "sellToken", "buyToken", "spender", "recipient"] as const) {
    if (!isLowerAddress(request[key])) throw new TypeError(`${key} must be a lowercase address.`);
  }
  if (request.sellToken === request.buyToken) throw new TypeError("sellToken and buyToken must differ.");
  if (!isDecimalUint(request.sellAmountRaw) || request.sellAmountRaw === "0") throw new TypeError("sellAmountRaw must be a positive decimal integer string.");
  if (!isDecimalUint(request.minBuyAmountRaw) || request.minBuyAmountRaw === "0") throw new TypeError("minBuyAmountRaw must be a positive decimal integer string.");
  if (request.mode !== "shadow" && request.mode !== "enforce") throw new TypeError("mode must be shadow or enforce.");
  if (request.recordId != null && (typeof request.recordId !== "string" || !/^rec_[0-9a-f]{24}$/.test(request.recordId))) {
    throw new TypeError("recordId must be a record id.");
  }
  if (request.category != null && request.category !== "predictions") {
    throw new TypeError("category must be predictions when present.");
  }
  return request as unknown as PermitRequestInput;
}

function currentNow(value: unknown): number {
  if (value == null) return Math.floor(Date.now() / 1000);
  if (!isSafeInt(value) || value <= 0) throw new TypeError("now must be a positive integer unix time.");
  return value;
}

export async function withTradePermit<T = unknown>(
  sign: PermitSignFunction<T>,
  options: WithTradePermitOptions<T>
): Promise<WithTradePermitResult<T>> {
  if (typeof sign !== "function") throw new TypeError("sign must be a function.");
  if (!isRecord(options)) throw new TypeError("options object is required.");
  if (!(options.client instanceof LiveRecordClient)) throw new TypeError("client must be a LiveRecordClient.");
  const request = validatePermitRequest(options.request);
  if (!Array.isArray(options.keys) || options.keys.length === 0) throw new TypeError("keys must be a non-empty list of verification keys.");
  const now = currentNow(options.now);
  const mode = request.mode;
  const report: TradePermitGuardReport = {
    stage: "request",
    mode,
    signed: false,
    decision: null,
    reasons: [],
    permitId: null,
    txHash: null,
    error: null,
  };
  const emit = (patch: Partial<TradePermitGuardReport>) => {
    Object.assign(report, patch);
    try {
      options.onReport?.({ ...report });
    } catch {
      // A report callback must not change the guard result.
    }
  };
  const refuse = (code: string, message: string, permit: TradePermit | null, reasons: string[] = []): never => {
    emit({ stage: report.stage, error: code, reasons });
    throw new TradePermitGuardError(code, message, permit, reasons);
  };

  let permit: TradePermit;
  try {
    permit = await options.client.createTradePermit(request);
    emit({ stage: "verify", permitId: permit?.permitId ?? null });
  } catch (caught) {
    const message = caught instanceof Error ? caught.message : "Permit request failed.";
    if (mode === "enforce") refuse("NETWORK_ERROR", `Permit request failed: ${message}`, null, ["NETWORK_ERROR"]);
    const result = await sign({
      permit: { permitId: "", decision: "unknown" } as unknown as TradePermit,
      request,
      intentHash: computeIntentHash(request),
      mode,
      decision: "unknown",
      reasons: [],
      verified: false,
      dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX,
      appendBuilderCode,
      ...(options.metadata ?? {}),
    } as SignContext);
    const txHash = extractTxHash(result);
    emit({ stage: "sign", signed: true, decision: "unknown", reasons: ["NETWORK_ERROR"], txHash, error: null });
    return { signed: true, result, permit: null, report };
  }

  const verified = verifyPermit(permit, options.keys, now);
  const reasons = [...verified.reasons];
  if (!verified.valid) {
    emit({ stage: "verify", decision: permit.decision ?? null, reasons });
    if (mode === "enforce") refuse("VERIFICATION_FAILED", `Permit verification failed: ${reasons.join(", ")}.`, permit, reasons);
  }
  const expectedIntent = computeIntentHash({
    chainId: permit.chainId,
    wallet: request.wallet,
    sellToken: request.sellToken,
    buyToken: request.buyToken,
    sellAmountRaw: request.sellAmountRaw,
    minBuyAmountRaw: request.minBuyAmountRaw,
    spender: request.spender,
    recipient: request.recipient,
  });
  if (permit.intentHash !== expectedIntent) reasons.push("INTENT_MISMATCH");
  if (permit.wallet !== request.wallet.toLowerCase()) reasons.push("WALLET_MISMATCH");
  if (permit.expiresAt <= now || permit.issuedAt > now + 30) reasons.push("EXPIRED");
  if (permit.recordId != null && request.recordId != null && permit.recordId !== request.recordId) reasons.push("RECORD_MISMATCH");
  let stateReason: string | null = null;
  if (options.stateReader) {
    try {
      const state = await options.stateReader();
      const hash = typeof state === "string" ? state : state ? computeStateHash(state) : null;
      if (!hash || !isHex64(hash)) stateReason = "STATE_UNAVAILABLE";
      else if (hash !== permit.stateHash) stateReason = "STATE_CHANGED";
    } catch {
      stateReason = "STATE_UNAVAILABLE";
    }
    if (stateReason) reasons.push(stateReason);
  }
  if (reasons.length > 0) {
    emit({ stage: "verify", decision: permit.decision ?? null, reasons });
    if (mode === "enforce") {
      const code = reasons.includes("STATE_CHANGED") || reasons.includes("STATE_UNAVAILABLE")
        ? "STATE_CHANGED"
        : reasons.includes("EXPIRED")
          ? "EXPIRED"
          : reasons.includes("INTENT_MISMATCH")
            ? "INTENT_MISMATCH"
            : reasons.includes("WALLET_MISMATCH")
              ? "WALLET_MISMATCH"
              : "VERIFICATION_FAILED";
      refuse(code, `Permit checks failed: ${reasons.join(", ")}.`, permit, reasons);
    }
  }
  if (permit.decision !== "allow") {
    const list = permit.reasons ?? [];
    emit({ stage: "decision", decision: permit.decision, reasons: list });
    if (mode === "enforce") {
      refuse(permit.decision === "hold" ? "PERMIT_HOLD" : "PERMIT_UNKNOWN", `Permit decision is ${permit.decision}: ${list.join(", ") || "no reason"}.`, permit, list);
    }
  }

  let signResult: T;
  try {
    signResult = await sign({
      permit,
      request,
      intentHash: expectedIntent,
      mode,
      decision: permit.decision,
      reasons: permit.reasons ?? [],
      verified: verified.valid,
      dataSuffix: HIRE_BUILDER_CODE_DATA_SUFFIX,
      appendBuilderCode,
      ...(options.metadata ?? {}),
    } as SignContext);
  } catch (caught) {
    emit({ stage: "sign", decision: permit.decision, reasons, error: "SIGN_FAILED" });
    throw caught;
  }
  const txHash = extractTxHash(signResult);
  emit({ stage: "sign", signed: true, decision: permit.decision, reasons, txHash });
  if (txHash && options.submitExecution !== false && permit.permitId) {
    void options.client.submitExecution(permit.permitId, txHash).catch(() => undefined);
  }
  return { signed: true, result: signResult, permit, report };
}

function extractTxHash(result: unknown): string | null {
  if (typeof result === "string" && /^0x[0-9a-fA-F]{64}$/.test(result)) return result.toLowerCase();
  if (isRecord(result)) {
    const value = result.txHash ?? result.hash ?? result.transactionHash;
    if (typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value)) return value.toLowerCase();
  }
  return null;
}

/** Adapter for a generic async transaction signer that returns a tx hash or an object with txHash. */
export function createAsyncPermitSigner<T = unknown>(
  sendTransaction: (context: SignContext) => Promise<T>
): PermitSignFunction<T> {
  if (typeof sendTransaction !== "function") throw new TypeError("sendTransaction must be a function.");
  return async (context) => {
    if (!context || !context.permit) throw new TypeError("sign context is required.");
    if (String(context.dataSuffix) !== HIRE_BUILDER_CODE_DATA_SUFFIX) {
      throw new Error("Builder Code suffix is missing.");
    }
    return sendTransaction(context);
  };
}

/** Minimal viem compatible wallet client surface. */
export interface ViemLikeWalletClient {
  sendTransaction: (args: Record<string, unknown>) => Promise<string>;
}

export interface ViemPermitSignerOptions {
  walletClient: ViemLikeWalletClient;
  /**
   * Build the transaction from the permit context. Return raw hex calldata in `data`.
   * This signer sets `dataSuffix` on the transaction and leaves `data` unchanged,
   * because viem >= 2.45.0 appends `dataSuffix` once when sending. Do not append
   * the suffix to `data` in the builder: that path produces two suffixes on viem.
   * For a raw signer that does not read `dataSuffix`, call `appendBuilderCode(tx.data)`
   * or use `context.appendBuilderCode(tx.data)` before sending.
   */
  buildTransaction: (context: SignContext) => Record<string, unknown> | Promise<Record<string, unknown>>;
  account?: unknown;
}

export function createViemPermitSigner(options: ViemPermitSignerOptions): PermitSignFunction<{ txHash: string }> {
  if (!isRecord(options) || !options.walletClient || typeof options.walletClient.sendTransaction !== "function") {
    throw new TypeError("walletClient with sendTransaction is required.");
  }
  if (typeof options.buildTransaction !== "function") throw new TypeError("buildTransaction must be a function.");
  return createAsyncPermitSigner(async (context) => {
    const built = await options.buildTransaction(context);
    if (!isRecord(built)) throw new TypeError("buildTransaction must return a transaction object.");
    const tx: Record<string, unknown> = { ...built };
    // Raw calldata plus dataSuffix only. viem >= 2.45.0 appends dataSuffix once.
    tx.dataSuffix = HIRE_BUILDER_CODE_DATA_SUFFIX;
    if (options.account !== undefined) tx.account = options.account;
    const txHash = await options.walletClient.sendTransaction(tx);
    if (typeof txHash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
      throw new Error("walletClient.sendTransaction did not return a transaction hash.");
    }
    return { txHash: txHash.toLowerCase() };
  });
}

/* Builder Code helpers shared with Hire. */
export const HIRE_BUILDER_CODE = "bc_32m3uifx";
export const HIRE_BUILDER_CODE_DATA_SUFFIX =
  "0x62635f33326d33756966780b0080218021802180218021802180218021";

/**
 * Append the ERC-8021 Builder Code suffix once to raw calldata. Idempotent.
 * Use this for raw signed transactions and ERC-4337 userOp.callData. Do not combine
 * it with viem `dataSuffix` on the same transaction. viem >= 2.45.0 appends
 * `dataSuffix` itself, so viem signers must pass raw `data` and `dataSuffix` only.
 */
export function appendBuilderCode(calldata: string): string {
  if (typeof calldata !== "string" || !/^0x[0-9a-fA-F]*$/.test(calldata)) throw new TypeError("calldata must be hex.");
  const suffix = HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
  const lower = calldata.toLowerCase();
  if (lower.endsWith(suffix)) return calldata;
  return `${calldata}${suffix}`;
}

/** Count occurrences of the Base Builder Code suffix in hex calldata or a userOp callData. */
export function countBuilderCodeSuffix(calldata: unknown): number {
  if (typeof calldata !== "string" || !/^0x[0-9a-fA-F]*$/.test(calldata)) return 0;
  const lower = calldata.toLowerCase().replace(/^0x/, "");
  const needle = HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
  let count = 0;
  let from = 0;
  for (;;) {
    const index = lower.indexOf(needle, from);
    if (index < 0) break;
    count += 1;
    from = index + needle.length;
  }
  return count;
}

/* ------------------------------------------------------------------ *
 * Focus-area view filters (site field names)
 * ------------------------------------------------------------------ */

export type LiveRecordView = "tokenized-stocks" | "vault-deposits" | "predictions";

/** Query parameters the site uses for the Tokenized Stocks view. */
export const LIVE_RECORD_VIEW_QUERIES = {
  tokenizedStocks: { track: "stocks" },
  predictions: { category: "predictions" },
  vaultDeposits: { ledgerKinds: ["deposit", "withdrawal"] },
} as const;

export function isTokenizedStocksRecord(record: unknown): boolean {
  return isRecord(record) && record.track === "stocks";
}

export function isVaultDepositLedgerRow(row: unknown): boolean {
  return isRecord(row) && (row.kind === "deposit" || row.kind === "withdrawal");
}

export function isPredictionPermit(permit: unknown): boolean {
  return isRecord(permit) && permit.category === "predictions";
}

/** Keep only Tokenized Stocks records returned by the site (track=stocks). */
export function filterTokenizedStocksRecords<T>(records: readonly T[]): T[] {
  return records.filter((record) => isTokenizedStocksRecord(record));
}

/** Keep only vault deposit and withdrawal flow rows from a Live Record ledger. */
export function filterVaultDepositFlows<T>(rows: readonly T[]): T[] {
  return rows.filter((row) => isVaultDepositLedgerRow(row));
}

/** Keep only prediction-market permits (category=predictions). */
export function filterPredictionPermits<T>(permits: readonly T[]): T[] {
  return permits.filter((permit) => isPredictionPermit(permit));
}

export interface PredictionPermitOutcome {
  permitId: string | null;
  decision: "allow" | "hold" | "unknown" | null;
  result: "matched" | "mismatched" | "late" | "failed" | null;
  reasons: string[];
}

/** Join prediction permits with execution outcomes by permitId. */
export function summarizePredictionOutcomes(
  permits: readonly TradePermit[],
  executions: readonly TradeExecution[] = []
): PredictionPermitOutcome[] {
  const byPermit = new Map<string, TradeExecution>();
  for (const execution of executions) {
    if (isRecord(execution) && typeof execution.permitId === "string") byPermit.set(execution.permitId, execution);
  }
  return filterPredictionPermits(permits).map((permit) => {
    const execution = byPermit.get(permit.permitId);
    return {
      permitId: typeof permit.permitId === "string" ? permit.permitId : null,
      decision: permit.decision ?? null,
      result: execution?.result ?? null,
      reasons: execution?.reasons ?? permit.reasons ?? [],
    };
  });
}

export const LIVE_RECORD_DISCOVERY_METHODOLOGY = {
  version: LIVE_RECORD_METHODOLOGY_VERSION,
  hash: LIVE_RECORD_METHODOLOGY_HASH,
} as const;
