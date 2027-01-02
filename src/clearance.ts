import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { domainToASCII } from "node:url";
import { SafeUrlError, VALID8_API_TIMEOUT_MS, safeFetch } from "./safe-fetch.js";

/** Offline Ed25519 verification for Valid8 Pre-Settlement Clearance Receipts. */

export const CLEARANCE_NETWORK = "eip155:8453" as const;
export const CLEARANCE_TESTNET_NETWORK = "eip155:84532" as const;
export const CLEARANCE_SUPPORTED_NETWORKS = [CLEARANCE_NETWORK, CLEARANCE_TESTNET_NETWORK] as const;
export const CLEARANCE_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const;
export const CLEARANCE_BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e" as const;
export const CLEARANCE_DEFAULT_TTL_SECONDS = 30 as const;
export const CLEARANCE_ALLOWED_TTL_SECONDS = [30, 300, 3600, 86400, 604800] as const;
export const CLEARANCE_BY_WALLET_MAX_LIMIT = 100 as const;
export const CLEARANCE_BY_WALLET_DEFAULT_LIMIT = 20 as const;
export const CLEARANCE_BY_WALLET_ROLES = ["payer", "payTo", "both"] as const;
export type ClearanceByWalletRole = (typeof CLEARANCE_BY_WALLET_ROLES)[number];

export interface ClearanceReceiptPayment {
  network: string;
  payer: string;
  payTo: string;
  asset: string;
  amount: string;
  resource: string;
  scheme: string;
  paymentFlow: string;
  payloadHash: string;
  requirementsHash: string;
  authorizationNonce: string;
  /** Optional bytes32 EIP-3009 nonce signed into the canonical receipt payload (0.5.2). */
  paymentNonce?: string;
  /** Optional bytes32 payment authorization hash signed into the canonical receipt payload (0.5.2). */
  authorizationHash?: string;
}

export interface ClearanceStanding {
  status: "allow" | "deny" | "review";
  ofacStatus: "not_detected" | "flagged" | "unavailable";
  ofacDatasetHash: string | null;
  agentScore?: unknown;
  contractCheck?: unknown;
  [key: string]: unknown;
}

export interface ClearanceIntentBinding {
  status: "matched" | "mismatched" | "unverified";
  expectedHost?: string;
  actualHost?: string;
  homographCheck: unknown;
  [key: string]: unknown;
}

export interface ClearanceDeliveryEvidence {
  status: "pending_settlement";
  reportEndpoint: string;
  [key: string]: unknown;
}

export type ClearanceBindingMode = "receipt_first_eip3009_nonce" | "nonce_first_fallback";
export interface ClearanceBindingMetadata {
  bindingMode: ClearanceBindingMode;
  recommendedEip3009Nonce: string | null;
}

/**
 * Binding mode metadata for a signed receipt. When paymentNonce is omitted (x402 exact
 * EIP-3009 default), receiptHash is the recommended EIP-3009 nonce. When paymentNonce
 * is supplied (non-selectable-nonce schemes), the nonce-first fallback mode applies.
 */
export function clearanceBindingMetadata(
  receipt: Pick<ClearanceReceipt, "receiptHash" | "payment">
): ClearanceBindingMetadata {
  if (receipt.payment && receipt.payment.paymentNonce) {
    return { bindingMode: "nonce_first_fallback", recommendedEip3009Nonce: null };
  }
  return {
    bindingMode: "receipt_first_eip3009_nonce",
    recommendedEip3009Nonce: receipt.receiptHash ?? null,
  };
}

/** Unsigned settlement link on a clearance verify response. Not part of the signed receipt. */
export interface ClearanceSettlementLink {
  status: "settled" | "unsettled";
  txHash: string | null;
  blockNumber: number | null;
  settledAt: string | null;
  method: "eip3009_nonce";
}

/** Unsigned settlement fields that may appear on a clearance verify response. */
export interface ClearanceVerifySettlement {
  settlementLink?: ClearanceSettlementLink;
  settlementNote?: string;
}

export interface ClearanceReceipt {
  receiptId: string;
  issuedAt: string;
  /** Deterministic digest of the unsigned receipt, when present. */
  receiptDigest?: string;
  /** Optional signed issuer clock claim in Unix milliseconds (0.11.0). */
  issuedAtMs?: number;
  /** Optional random per-issuance id `v8iss_` + 32 hex (0.11.0). */
  issuanceId?: string;
  /** Optional signed Commerce Payments Protocol identifier bound to this receipt. */
  commercePaymentId?: string;
  expiresAt: string;
  /** Optional signed expected host for 0.5.2 receipt intent binding. */
  expectedHost?: string;
  /** Deterministic SHA-256 hash of the unsigned receipt without receiptHash (0.5.2). */
  receiptHash?: string;
  payment: ClearanceReceiptPayment;
  standing?: ClearanceStanding;
  intentBinding?: ClearanceIntentBinding;
  deliveryEvidence?: ClearanceDeliveryEvidence;
  identity: Record<string, unknown>;
  screening: Record<string, unknown>;
  price?: Record<string, unknown>;
  policy: {
    decision: "allow" | "deny" | "review";
    policyVersion: string;
    maxAmount: string | null;
    priceAnomalyScore: number;
    reasons: string[];
    [key: string]: unknown;
  };
  evidence: Record<string, unknown>;
  settlement: Record<string, unknown>;
  /** Optional unsigned settlement link from a clearance verify response. */
  settlementLink?: ClearanceSettlementLink;
  /** Optional unsigned settlement note from a clearance verify response. */
  settlementNote?: string;
  legalDisclaimer: string;
  signature: {
    algorithm: "Ed25519";
    keyId: string;
    value: string;
  };
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(",")}}`;
}

export function loadEd25519PublicKey(value: string | KeyObject): KeyObject | null {
  if (typeof value !== "string") return value;
  const text = value.trim();
  if (!text) return null;
  try {
    if (text.includes("BEGIN")) return createPublicKey(text);
    const hex = text.replace(/^0x/, "");
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return createPublicKey({
        key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]),
        format: "der",
        type: "spki",
      });
    }
    const raw = Buffer.from(text, "base64url");
    if (raw.length === 32) {
      return createPublicKey({
        key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]),
        format: "der",
        type: "spki",
      });
    }
  } catch {
    return null;
  }
  return null;
}

/** Fetch the current clearance signer keys from /.well-known/valid8-signers.json. */
export async function fetchClearanceSigners(
  baseUrl = "https://valid8tion.xyz",
  fetchImpl: typeof fetch = fetch
): Promise<Array<{ keyId: string; publicKey: string }>> {
  const response = await fetchImpl(`${baseUrl.replace(/\/+$/, "")}/.well-known/valid8-signers.json`, {
    method: "GET",
    headers: { accept: "application/json" },
  });
  if (!response.ok) return [];
  const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
  const list = Array.isArray(body?.clearanceSigners) ? (body?.clearanceSigners as unknown[]) : [];
  return list
    .map((item) => {
      if (!item || typeof item !== "object") return null;
      const record = item as Record<string, unknown>;
      if (typeof record.keyId !== "string" || typeof record.publicKey !== "string") return null;
      return { keyId: record.keyId, publicKey: record.publicKey };
    })
    .filter((item): item is { keyId: string; publicKey: string } => item !== null);
}

export function clearanceReceiptFieldReasons(receipt: ClearanceReceipt): string[] {
  const reasons: string[] = [];
  const record = receipt as unknown as Record<string, unknown>;
  const network = receipt.payment?.network;
  if (typeof network !== "string" || !(CLEARANCE_SUPPORTED_NETWORKS as readonly string[]).includes(network)) {
    reasons.push("network_not_supported");
  }
  if (record.issuanceId !== undefined) {
    if (typeof record.issuanceId !== "string" || !/^v8iss_[0-9a-f]{32}$/.test(record.issuanceId)) reasons.push("issuance_id_malformed");
  }
  if (record.issuedAtMs !== undefined) {
    const value = record.issuedAtMs;
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
      reasons.push("issued_at_ms_malformed");
    } else {
      const issuedMs = Date.parse(typeof receipt.issuedAt === "string" ? receipt.issuedAt : "");
      if (!Number.isFinite(issuedMs) || Math.abs(value - issuedMs) > 1000) reasons.push("issued_at_ms_mismatch");
    }
  }
  if (record.commercePaymentId !== undefined) {
    if (
      typeof record.commercePaymentId !== "string" ||
      record.commercePaymentId.length < 8 ||
      record.commercePaymentId.length > 160 ||
      !/^[A-Za-z0-9_.:-]+$/.test(record.commercePaymentId)
    ) {
      reasons.push("commerce_payment_id_malformed");
    }
  }
  return reasons;
}

export function verifyClearanceReceipt(
  receipt: ClearanceReceipt,
  publicKeys: Array<string | KeyObject>
): { valid: boolean; reason: string | null; keyId: string | null } {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { valid: false, reason: "receipt_malformed", keyId: null };
  }
  const fieldReasons = clearanceReceiptFieldReasons(receipt);
  if (fieldReasons.length > 0) {
    return { valid: false, reason: fieldReasons[0], keyId: receipt.signature?.keyId ?? null };
  }
  const signature = receipt.signature;
  if (!signature || signature.algorithm !== "Ed25519" || typeof signature.value !== "string") {
    return { valid: false, reason: "signature_missing", keyId: null };
  }
  const keys = publicKeys
    .map((entry) => loadEd25519PublicKey(entry))
    .filter((entry): entry is KeyObject => entry !== null);
  if (keys.length === 0) return { valid: false, reason: "signing_key_unavailable", keyId: signature.keyId ?? null };
  if (typeof receipt.receiptHash === "string" && receipt.receiptHash) {
    if (computeClearanceReceiptHash(receipt).toLowerCase() !== receipt.receiptHash.toLowerCase()) {
      return { valid: false, reason: "receipt_hash_mismatch", keyId: signature.keyId ?? null };
    }
  }
  const {
    signature: _signature,
    settlementLink: _settlementLink,
    settlementNote: _settlementNote,
    ...unsigned
  } = receipt;
  const payload = Buffer.from(canonicalJson(unsigned), "utf8");
  let bytes: Buffer;
  try {
    bytes = Buffer.from(signature.value, "base64url");
  } catch {
    return { valid: false, reason: "signature_malformed", keyId: signature.keyId ?? null };
  }
  for (const key of keys) {
    try {
      if (cryptoVerify(null, payload, key, bytes)) {
        return { valid: true, reason: null, keyId: signature.keyId ?? null };
      }
    } catch {
      // Try the next key.
    }
  }
  return { valid: false, reason: "signature_invalid", keyId: signature.keyId ?? null };
}

/** Verify expiry and exact payment binding locally without calling the server. */
/** Recompute the deterministic SHA-256 receiptHash over the unsigned receipt without receiptHash. */
export function computeClearanceReceiptHash(receipt: ClearanceReceipt): string {
  const {
    signature: _signature,
    receiptHash: _receiptHash,
    settlementLink: _settlementLink,
    settlementNote: _settlementNote,
    ...unsigned
  } = receipt;
  return `0x${createHash("sha256").update(canonicalJson(unsigned)).digest("hex")}`;
}

function normalizeExpectedHost(value: string): string {
  const trimmed = value.trim().toLowerCase();
  const host = trimmed.includes("://") ? new URL(trimmed).hostname : trimmed.replace(/\/.*$/, "");
  return domainToASCII(host.replace(/\.$/, "")) || host;
}

export function checkClearanceReceiptBinding(
  receipt: ClearanceReceipt,
  expected: Partial<ClearanceReceiptPayment> & {
    now?: number;
    expectedHost?: string;
    receiptHash?: string;
    authorizationHash?: string;
    commercePaymentId?: string;
  }
): { ok: boolean; expired: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const nowMs = expected.now ?? Date.now();
  const expires = Date.parse(receipt.expiresAt ?? "");
  const expired = !Number.isFinite(expires) || expires <= nowMs;
  if (expired) reasons.push("receipt_expired");
  reasons.push(...clearanceReceiptFieldReasons(receipt));
  if (expected.commercePaymentId) {
    if ((receipt.commercePaymentId ?? null) !== expected.commercePaymentId) reasons.push("commerce_payment_binding_mismatch");
  }
  for (const field of [
    "network",
    "payer",
    "payTo",
    "asset",
    "amount",
    "resource",
    "scheme",
    "paymentFlow",
    "payloadHash",
    "requirementsHash",
    "authorizationNonce",
    "paymentNonce",
    "authorizationHash",
  ] as const) {
    const wanted = expected[field];
    if (wanted == null || wanted === "") continue;
    const actual = receipt.payment?.[field];
    if (actual == null) {
      reasons.push(`payment_${field}_missing`);
      continue;
    }
    const caseInsensitive = field === "payer" || field === "payTo" || field === "asset";
    const equal = caseInsensitive
      ? String(actual).toLowerCase() === String(wanted).toLowerCase()
      : String(actual) === String(wanted);
    if (!equal) reasons.push(`payment_${field}_mismatch`);
  }
  if (expected.receiptHash) {
    if (!receipt.receiptHash) reasons.push("receipt_hash_missing");
    else if (receipt.receiptHash.toLowerCase() !== expected.receiptHash.toLowerCase()) {
      reasons.push("receipt_hash_mismatch");
    }
  }
  if (expected.expectedHost) {
    const wanted = normalizeExpectedHost(expected.expectedHost);
    const boundHost = receipt.intentBinding?.expectedHost ?? receipt.intentBinding?.actualHost ?? receipt.expectedHost;
    // Legacy 0.5.0/0.5.1 receipts carry no signed host, so only enforce when bound or when a binding layer is present.
    if (boundHost != null && boundHost !== "") {
      if (normalizeExpectedHost(String(boundHost)) !== wanted) reasons.push("intent_binding_host_mismatch");
    } else if (receipt.intentBinding) {
      reasons.push("intent_binding_host_missing");
    }
  }
  if (receipt.intentBinding?.status === "mismatched" && !reasons.includes("intent_binding_host_mismatch")) {
    reasons.push("INTENT_BINDING_MISMATCHED");
  }
  return { ok: reasons.length === 0, expired, reasons };
}

export function hashHex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/* ------------------------------------------------------------------ *
 * Issuance and timing helpers (0.11.0)
 * ------------------------------------------------------------------ */

export function isSupportedClearanceNetwork(network: unknown): network is typeof CLEARANCE_SUPPORTED_NETWORKS[number] {
  return typeof network === "string" && (CLEARANCE_SUPPORTED_NETWORKS as readonly string[]).includes(network);
}

export function isAllowedClearanceTtl(value: unknown): value is typeof CLEARANCE_ALLOWED_TTL_SECONDS[number] {
  return typeof value === "number" && (CLEARANCE_ALLOWED_TTL_SECONDS as readonly number[]).includes(value);
}

export function isValidClearanceIssuanceId(value: unknown): value is string {
  return typeof value === "string" && /^v8iss_[0-9a-f]{32}$/.test(value);
}

export function isValidCommercePaymentId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length >= 8 &&
    value.length <= 160 &&
    /^[A-Za-z0-9_.:-]+$/.test(value)
  );
}

export function isValidWholeTimestampMs(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export const CLEARANCE_ISSUE_ROUTES = { issue: "/api/x402/clearance/issue" } as const;
export const CLEARANCE_BY_WALLET_ROUTE = "/api/x402/clearance/by-wallet" as const;

export interface ClearanceIssueRequest {
  network: string;
  payer: string;
  payTo: string;
  asset: string;
  amount: string;
  [key: string]: unknown;
  ttlSeconds?: number;
  commercePaymentId?: string;
}

export interface ClearanceIssueResult {
  ok: boolean;
  status: number;
  receipt?: ClearanceReceipt;
  body?: unknown;
  error?: string;
  /** Underlying error message when the request did not complete. */
  detail?: string;
}

/** Request a clearance receipt from the site. ttlSeconds is limited to the site's allowed values. */
export async function issueClearanceReceipt(
  request: ClearanceIssueRequest,
  options: { baseUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number; integrator?: string } = {}
): Promise<ClearanceIssueResult> {
  if (!request || typeof request !== "object" || Array.isArray(request)) {
    return { ok: false, status: 0, error: "request_malformed" };
  }
  if (!isSupportedClearanceNetwork(request.network)) {
    return { ok: false, status: 0, error: "network_not_supported" };
  }
  for (const key of ["payer", "payTo", "asset"] as const) {
    if (typeof request[key] !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(request[key])) {
      return { ok: false, status: 0, error: `${key}_malformed` };
    }
  }
  if (typeof request.amount !== "string" || !/^(0|[1-9]\d{0,77})$/.test(request.amount)) {
    return { ok: false, status: 0, error: "amount_malformed" };
  }
  if (request.ttlSeconds !== undefined && !isAllowedClearanceTtl(request.ttlSeconds)) {
    return { ok: false, status: 0, error: "ttl_not_allowed" };
  }
  if (request.commercePaymentId !== undefined && !isValidCommercePaymentId(request.commercePaymentId)) {
    return { ok: false, status: 0, error: "commerce_payment_id_malformed" };
  }
  const payload: Record<string, unknown> = { ...request };
  if (request.ttlSeconds === undefined) payload.ttlSeconds = CLEARANCE_DEFAULT_TTL_SECONDS;
  const timeoutMs = options.timeoutMs ?? VALID8_API_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs < 100 || timeoutMs > VALID8_API_TIMEOUT_MS) {
    return { ok: false, status: 0, error: "timeout_malformed" };
  }
  const base = (options.baseUrl ?? "https://valid8tion.xyz").replace(/\/+$/, "");
  try {
    const response = await safeFetch(
      options.fetchImpl ?? fetch,
      `${base}${CLEARANCE_ISSUE_ROUTES.issue}`,
      {
        method: "POST",
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          ...(options.integrator ? { "x-valid8-integrator": options.integrator } : {}),
        },
        body: JSON.stringify(payload),
      },
      timeoutMs,
      true
    );
    const text = await response.text().catch(() => "");
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text || null;
    }
    if (!response.ok) {
      const record = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
      const error = typeof record.error === "string" ? record.error : `issuance_http_${response.status}`;
      return { ok: false, status: response.status, body, error };
    }
    const record = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
    const receipt = (record.receipt ?? body) as ClearanceReceipt;
    if (!receipt || typeof receipt !== "object" || typeof (receipt as ClearanceReceipt).receiptId !== "string") {
      return { ok: false, status: response.status, body, error: "receipt_missing" };
    }
    return { ok: true, status: response.status, receipt, body };
  } catch (caught) {
    const detail = caught instanceof Error ? caught.message : String(caught);
    if (caught instanceof SafeUrlError) {
      return { ok: false, status: 0, error: caught.code, detail };
    }
    const name = caught instanceof Error ? caught.name : "";
    const code = (caught as { code?: unknown } | null)?.code;
    if (
      name === "AbortError" ||
      name === "TimeoutError" ||
      code === "ABORT_ERR" ||
      code === "ETIMEDOUT" ||
      code === "UND_ERR_CONNECT_TIMEOUT" ||
      code === "UND_ERR_HEADERS_TIMEOUT" ||
      code === "UND_ERR_BODY_TIMEOUT"
    ) {
      return { ok: false, status: 0, error: "issuance_timeout", detail };
    }
    return { ok: false, status: 0, error: "issuance_unreachable", detail };
  }
}

/* ------------------------------------------------------------------ *
 * Receipts by wallet (free lookup)
 * ------------------------------------------------------------------ */

export type ClearanceNetworkLabel = "Base" | "Base Sepolia";

function deriveClearanceNetworkLabel(network: unknown): { networkLabel: ClearanceNetworkLabel; testnet: boolean } | null {
  if (network === CLEARANCE_NETWORK) return { networkLabel: "Base", testnet: false };
  if (network === CLEARANCE_TESTNET_NETWORK) return { networkLabel: "Base Sepolia", testnet: true };
  return null;
}

export interface ClearanceByWalletItem {
  receiptId: string;
  issuedAt: string;
  issuedAtMs?: number;
  issuanceId?: string;
  expiry: string;
  expiresAt: string;
  network: string;
  decision: string;
  payer: string;
  payTo: string;
  amount: string;
  receiptHash: string;
  receiptDigest: string;
  receipt: ClearanceReceipt;
  /** Unsigned response label derived from the signed payment.network. */
  networkLabel?: ClearanceNetworkLabel;
  /** True when payment.network is eip155:84532. */
  testnet?: boolean;
  /** Present when a server label disagreed with the signed payment.network; the signed value was kept. */
  networkLabelMismatch?: boolean;
  offlineVerification?: { valid: boolean; reason: string | null; keyId: string | null } | null;
}

export interface ClearanceByWalletResponse {
  ok: boolean;
  status: number;
  items: ClearanceByWalletItem[];
  limit: number;
  nextCursor: string | null;
  role: ClearanceByWalletRole;
  lookup: "free";
  verify: string;
  error?: string;
}

export async function listClearanceReceiptsByWallet(
  address: string,
  options: {
    role?: ClearanceByWalletRole;
    cursor?: string;
    limit?: number;
    network?: string;
    baseUrl?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    publicKeys?: Array<string | KeyObject>;
    verifyOffline?: boolean;
  } = {}
): Promise<ClearanceByWalletResponse> {
  const fail = (error: string, status = 0): ClearanceByWalletResponse => ({
    ok: false,
    status,
    items: [],
    limit: CLEARANCE_BY_WALLET_DEFAULT_LIMIT,
    nextCursor: null,
    role: options.role ?? "payer",
    lookup: "free",
    verify: "GET /api/x402/clearance/verify",
    error,
  });
  if (typeof address !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(address.trim())) return fail("address_malformed");
  const role = options.role ?? "payer";
  if (!(CLEARANCE_BY_WALLET_ROLES as readonly string[]).includes(role)) return fail("role_malformed");
  const limit = options.limit ?? CLEARANCE_BY_WALLET_DEFAULT_LIMIT;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > CLEARANCE_BY_WALLET_MAX_LIMIT) return fail("limit_malformed");
  if (options.cursor !== undefined && (typeof options.cursor !== "string" || options.cursor.length > 300 || !/^[A-Za-z0-9_.:\-=+]+$/.test(options.cursor))) return fail("cursor_malformed");
  if (options.network !== undefined && !isSupportedClearanceNetwork(options.network)) return fail("network_not_supported");
  const timeoutMs = options.timeoutMs ?? VALID8_API_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs < 100 || timeoutMs > VALID8_API_TIMEOUT_MS) return fail("timeout_malformed");
  const params = new URLSearchParams({ address: address.trim().toLowerCase(), role, limit: String(limit) });
  if (options.cursor) params.set("cursor", options.cursor);
  if (options.network) params.set("network", options.network);
  const base = (options.baseUrl ?? "https://valid8tion.xyz").replace(/\/+$/, "");
  try {
    const response = await safeFetch(
      options.fetchImpl ?? fetch,
      `${base}${CLEARANCE_BY_WALLET_ROUTE}?${params.toString()}`,
      { method: "GET", headers: { accept: "application/json" } },
      timeoutMs,
      true
    );
    const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
    if (!response.ok || !body || body.ok !== true) {
      const error = typeof body?.error === "string" ? body.error : `by_wallet_http_${response.status}`;
      return { ...fail(error, response.status), ...(body ?? {}) } as ClearanceByWalletResponse;
    }
    const rawItems = Array.isArray(body.items) ? body.items : [];
    const keys = options.publicKeys ?? [];
    const items: ClearanceByWalletItem[] = [];
    for (const raw of rawItems) {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
      const item = raw as Record<string, unknown>;
      const receiptRaw = item.receipt;
      const receipt =
        receiptRaw && typeof receiptRaw === "object" && !Array.isArray(receiptRaw)
          ? (receiptRaw as ClearanceReceipt)
          : undefined;
      const paymentRaw = receipt?.payment as unknown;
      const paymentNetwork =
        paymentRaw && typeof paymentRaw === "object" && !Array.isArray(paymentRaw)
          ? (paymentRaw as Record<string, unknown>).network
          : undefined;
      // A label can never override the signed payment.network.
      const derived = deriveClearanceNetworkLabel(paymentNetwork);
      const out: Record<string, unknown> = { ...item };
      if (derived) {
        const serverLabel = item.networkLabel;
        const serverTestnet = item.testnet;
        const labelDisagrees =
          serverLabel !== undefined &&
          serverLabel !== null &&
          (typeof serverLabel !== "string" || serverLabel !== derived.networkLabel);
        const testnetDisagrees =
          serverTestnet !== undefined &&
          serverTestnet !== null &&
          (typeof serverTestnet !== "boolean" || serverTestnet !== derived.testnet);
        out.networkLabel = derived.networkLabel;
        out.testnet = derived.testnet;
        if (labelDisagrees || testnetDisagrees) out.networkLabelMismatch = true;
        else delete out.networkLabelMismatch;
      } else {
        if (typeof item.networkLabel !== "string") delete out.networkLabel;
        if (typeof item.testnet !== "boolean") delete out.testnet;
        delete out.networkLabelMismatch;
      }
      // Guard in case the server ignores the network query parameter.
      if (options.network && paymentNetwork !== options.network) continue;
      const offlineVerification =
        options.verifyOffline && receipt && keys.length > 0 ? verifyClearanceReceipt(receipt, keys) : null;
      out.offlineVerification = offlineVerification;
      items.push(out as unknown as ClearanceByWalletItem);
    }
    return {
      ok: true,
      status: response.status,
      items,
      limit,
      nextCursor: typeof body.nextCursor === "string" ? body.nextCursor : null,
      role: ((body.role as ClearanceByWalletRole) ?? role),
      lookup: "free",
      verify: typeof body.verify === "string" ? body.verify : "GET /api/x402/clearance/verify",
    };
  } catch {
    return fail("by_wallet_unreachable");
  }
}

/* ------------------------------------------------------------------ *
 * Receipt anchor inclusion proofs (offline verifier)
 * ------------------------------------------------------------------ */

export interface ReceiptAnchorLeafInput {
  receiptDigest: string;
  issuanceId: string;
  issuedAtMs: number;
}

export interface ReceiptAnchorProof {
  leaf?: string;
  leafHash?: string;
  siblings?: string[];
  proof?: string[];
  root: string;
}

/** Anchor leaf hash: SHA-256 of the JCS of {receiptDigest, issuanceId, issuedAtMs}, hex without 0x. */
export function computeReceiptAnchorLeaf(input: ReceiptAnchorLeafInput): string {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new TypeError("anchor leaf input must be an object.");
  if (typeof input.receiptDigest !== "string" || !/^[0-9a-fA-F]{64}$/.test(input.receiptDigest)) throw new TypeError("receiptDigest must be 64 hex characters.");
  if (!isValidClearanceIssuanceId(input.issuanceId)) throw new TypeError("issuanceId must match v8iss_ + 32 lowercase hex.");
  if (!isValidWholeTimestampMs(input.issuedAtMs)) throw new TypeError("issuedAtMs must be a non-negative whole integer.");
  return hashHex(canonicalJson({
    receiptDigest: input.receiptDigest.toLowerCase(),
    issuanceId: input.issuanceId,
    issuedAtMs: input.issuedAtMs,
  }));
}

export function computeReceiptAnchorLeafForReceipt(receipt: ClearanceReceipt): string {
  if (!receipt || typeof receipt !== "object") throw new TypeError("receipt must be an object.");
  const digest = typeof receipt.receiptDigest === "string" ? receipt.receiptDigest.replace(/^0x/, "") : "";
  if (!/^[0-9a-fA-F]{64}$/.test(digest)) throw new TypeError("receipt.receiptDigest must be 64 hex characters.");
  if (!isValidClearanceIssuanceId(receipt.issuanceId)) throw new TypeError("receipt.issuanceId is missing or malformed.");
  if (!isValidWholeTimestampMs(receipt.issuedAtMs)) throw new TypeError("receipt.issuedAtMs is missing or malformed.");
  return computeReceiptAnchorLeaf({ receiptDigest: digest, issuanceId: receipt.issuanceId, issuedAtMs: receipt.issuedAtMs });
}

function anchorHashPair(left: string, right: string): string {
  return createHash("sha256").update(Buffer.from(`${left}${right}`, "hex")).digest("hex");
}

/** Compute the anchor Merkle root: leaves sorted, odd last leaf duplicated at each layer. */
export function computeReceiptAnchorRoot(leaves: readonly string[]): { root: string; levels: string[][] } {
  if (!Array.isArray(leaves) || leaves.length === 0) throw new TypeError("leaves must be a non-empty array.");
  const cleaned = leaves.map((leaf) => {
    if (typeof leaf !== "string" || !/^[0-9a-fA-F]{64}$/.test(leaf)) throw new TypeError("each anchor leaf must be 64 hex characters.");
    return leaf.toLowerCase();
  });
  let level = [...cleaned].sort();
  const levels: string[][] = [level];
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i] as string;
      const right = i + 1 < level.length ? (level[i + 1] as string) : left;
      next.push(anchorHashPair(left, right));
    }
    levels.push(next);
    level = next;
  }
  return { root: level[0] as string, levels };
}

/** Build an inclusion proof for one leaf. */
export function buildReceiptAnchorProof(leaves: readonly string[], leaf: string): { leaf: string; siblings: string[]; root: string } {
  const target = typeof leaf === "string" ? leaf.toLowerCase() : "";
  if (!/^[0-9a-f]{64}$/.test(target)) throw new TypeError("leaf must be 64 hex characters.");
  const { root, levels } = computeReceiptAnchorRoot(leaves);
  let index = (levels[0] as string[]).indexOf(target);
  if (index < 0) throw new TypeError("leaf is not in the anchor set.");
  const siblings: string[] = [];
  for (let depth = 0; depth < levels.length - 1; depth += 1) {
    const level = levels[depth] as string[];
    const pairIndex = index % 2 === 0 ? index + 1 : index - 1;
    siblings.push(level[pairIndex] ?? (level[index] as string));
    index = Math.floor(index / 2);
  }
  return { leaf: target, siblings, root };
}

/** Verify an anchor inclusion proof offline. Returns false on any malformed field. */
export function verifyReceiptAnchorProof(proof: ReceiptAnchorProof, expected?: { root?: string; leaf?: string }): boolean {
  try {
    if (!proof || typeof proof !== "object" || Array.isArray(proof)) return false;
    const leaf = (proof.leaf ?? proof.leafHash ?? "").toLowerCase();
    const root = (proof.root ?? "").toLowerCase().replace(/^0x/, "");
    const siblingsRaw = proof.siblings ?? proof.proof ?? [];
    if (!/^[0-9a-f]{64}$/.test(leaf) || !/^[0-9a-f]{64}$/.test(root)) return false;
    if (!Array.isArray(siblingsRaw) || siblingsRaw.length > 64) return false;
    if (expected?.root && expected.root.toLowerCase().replace(/^0x/, "") !== root) return false;
    if (expected?.leaf && expected.leaf.toLowerCase() !== leaf) return false;
    let current = leaf;
    for (const siblingRaw of siblingsRaw) {
      if (typeof siblingRaw !== "string" || !/^[0-9a-fA-F]{64}$/.test(siblingRaw)) return false;
      const sibling = siblingRaw.toLowerCase();
      current = current <= sibling ? anchorHashPair(current, sibling) : anchorHashPair(sibling, current);
    }
    return current === root;
  } catch {
    return false;
  }
}

/**
 * Verify an anchor proof for a signed clearance receipt.
 * Honest limit: an anchor shows the receipt existed no later than the anchor
 * block time. It does not prove seller ownership or settlement.
 */
export function verifyReceiptAnchorForReceipt(
  receipt: ClearanceReceipt,
  proof: ReceiptAnchorProof,
  publicKeys: Array<string | KeyObject>
): { valid: boolean; reason: string | null; leaf: string | null } {
  const checked = verifyClearanceReceipt(receipt, publicKeys);
  if (!checked.valid) return { valid: false, reason: checked.reason, leaf: null };
  let leaf: string;
  try {
    leaf = computeReceiptAnchorLeafForReceipt(receipt);
  } catch {
    return { valid: false, reason: "anchor_leaf_unavailable", leaf: null };
  }
  if (!verifyReceiptAnchorProof(proof, { leaf })) return { valid: false, reason: "anchor_proof_invalid", leaf };
  return { valid: true, reason: null, leaf };
}

/* ------------------------------------------------------------------ *
 * Base Sepolia clearing scheme compatibility
 * ------------------------------------------------------------------ */

export interface ClearingCompatibilityResult {
  ok: boolean;
  network: string;
  scheme: string;
  supported: boolean;
  selectableNonce: boolean;
  fallback: "nonce_first" | "none";
  canBind: boolean;
  reasons: string[];
  note: string;
}

/**
 * Report whether a clearance receipt can bind to a clearing-scheme payment.
 * Clearing payments may have no selectable nonce; in that case the existing
 * nonce-first fallback is reported. Mainnet and Base Sepolia testnet are supported.
 */
export function checkClearingCompatibility(
  receipt: Pick<ClearanceReceipt, "payment"> & { scheme?: string },
  options: { scheme?: string; hasSelectableNonce?: boolean } = {}
): ClearingCompatibilityResult {
  const network = receipt?.payment?.network ?? "";
  const scheme = options.scheme ?? receipt?.payment?.scheme ?? receipt?.scheme ?? "exact";
  const reasons: string[] = [];
  if (!isSupportedClearanceNetwork(network)) reasons.push("network_not_supported");
  const selectableNonce = options.hasSelectableNonce ?? Boolean(receipt?.payment?.authorizationNonce || receipt?.payment?.paymentNonce);
  const clearing = typeof scheme === "string" && /clearing/i.test(scheme);
  if (!selectableNonce) reasons.push("nonce_not_selectable");
  const canBind = isSupportedClearanceNetwork(network) && (selectableNonce || clearing);
  return {
    ok: canBind,
    network,
    scheme,
    supported: isSupportedClearanceNetwork(network),
    selectableNonce,
    fallback: selectableNonce ? "nonce_first" : "none",
    canBind,
    reasons: canBind && !selectableNonce ? [] : reasons,
    note: selectableNonce
      ? "The receipt binds to a payment with a selectable nonce."
      : clearing
        ? "The clearing scheme has no selectable nonce; the existing nonce-first fallback applies."
        : "No selectable nonce is available for this payment scheme.",
  };
}
