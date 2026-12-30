import { randomBytes } from "node:crypto";
import { integratorHeaders } from "./attribution.js";
import { domainToASCII } from "node:url";
import {
  canonicalJson,
  checkClearanceReceiptBinding,
  clearanceBindingMetadata,
  computeClearanceReceiptHash,
  fetchClearanceSigners,
  hashHex,
  loadEd25519PublicKey,
  verifyClearanceReceipt,
  type ClearanceBindingMetadata,
  type ClearanceBindingMode,
  type ClearanceDeliveryEvidence,
  type ClearanceIntentBinding,
  type ClearanceReceipt,
  type ClearanceReceiptPayment,
  type ClearanceStanding,
} from "./clearance.js";

export {
  canonicalJson,
  checkClearanceReceiptBinding,
  clearanceBindingMetadata,
  computeClearanceReceiptHash,
  fetchClearanceSigners,
  loadEd25519PublicKey,
  verifyClearanceReceipt,
  type ClearanceBindingMetadata,
  type ClearanceBindingMode,
  type ClearanceDeliveryEvidence,
  type ClearanceIntentBinding,
  type ClearanceReceipt,
  type ClearanceReceiptPayment,
  type ClearanceStanding,
};

export const SPEND_GUARD_BASE_NETWORK = "eip155:8453";
export const SPEND_GUARD_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

export interface PaymentRequiredAcceptLike {
  scheme?: string;
  network?: string;
  asset?: string;
  amount?: string | number;
  maxAmountRequired?: string | number;
  payTo?: string;
  recipient?: string;
  resource?: string;
  maxTimeoutSeconds?: number;
  [key: string]: unknown;
}

export interface PaymentRequiredLike {
  x402Version?: number | string;
  resource?: string | { url?: string; description?: string; mimeType?: string };
  accepts?: PaymentRequiredAcceptLike[];
  [key: string]: unknown;
}

export class SpendGuardError extends Error {
  code: string;
  reasonCodes: string[];
  decision: string | null;
  receipt: ClearanceReceipt | null;
  constructor(input: {
    code: string;
    message: string;
    reasonCodes?: string[];
    decision?: string | null;
    receipt?: ClearanceReceipt | null;
  }) {
    super(input.message);
    this.name = "SpendGuardError";
    this.code = input.code;
    this.reasonCodes = input.reasonCodes ?? [];
    this.decision = input.decision ?? null;
    this.receipt = input.receipt ?? null;
  }
}

export interface SpendGuardOptions {
  /** Valid8 API origin. Defaults to https://quicksilveralgo.com. */
  baseUrl?: string;
  /** Valid8 origin for signer discovery. Defaults to https://valid8tion.xyz. */
  signersUrl?: string;
  /** Offline Ed25519 public key(s). When set, signer discovery is skipped. */
  publicKey?: string | string[];
  /** Require a verified Ed25519 receipt signature. Defaults to true. */
  verifySignature?: boolean;
  /** Payer wallet address that will sign EIP-3009 / Permit2. */
  payer?: string;
  /** Optional bearer API key or $VLD8 wallet header. */
  apiKey?: string;
  /** Optional integrator id sent as X-Valid8-Integrator. */
  integrator?: string;
  wallet?: string;
  /** Optional saved Valid8 Spend Guard policy id owned by the API key wallet. */
  policyId?: string;
  /** Local buyer policy caps. */
  maxAmountAtomic?: string;
  maxPriceMultiplier?: number;
  pinnedPayTo?: string;
  /** Explicit hostname the buyer intends to pay. */
  expectedHost?: string;
  /** Hostname allowlist. Non-ASCII and punycode hosts are rejected unless listed. */
  allowedHosts?: string[];
  /** Explicit recipient address the buyer intends to pay. */
  expectedPayTo?: string;
  /** Recipient address allowlist. */
  allowedPayTo?: string[];
  /** Optional bytes32 EIP-3009 payment nonce to sign into the clearance receipt. */
  paymentNonce?: string;
  /** Optional bytes32 payment authorization hash to sign into the clearance receipt. */
  authorizationHash?: string;
  /** Require the issued receipt to carry this exact deterministic receiptHash. */
  expectedReceiptHash?: string;
  /** Logical payment intent identifier for retry idempotency. */
  intentKey?: string;
  /** Allow a duplicate authorization for the same payment intent. Defaults to false. */
  allowDuplicateRetry?: boolean;
  /** Local idempotency ledger TTL in milliseconds. Defaults to ten minutes. */
  ledgerTtlMs?: number;
  /** Maximum local idempotency ledger entries. Defaults to 1000. */
  ledgerMaxEntries?: number;
  requireVerifiedBinding?: boolean;
  failMode?: "open" | "closed";
  ttlSeconds?: number;
  /** Allow a "review" decision to proceed. Defaults to false. */
  allowReview?: boolean;
  /** Default network/asset selection. */
  network?: string;
  asset?: string;
  fetchImpl?: typeof fetch;
  now?: () => number;
}

export interface InspectOverrides {
  payer?: string;
  paymentFlow?: string;
  payloadHash?: string;
  requirementsHash?: string;
  authorizationNonce?: string;
  paymentNonce?: string;
  authorizationHash?: string;
  expectedReceiptHash?: string;
  resource?: string;
  maxAmountAtomic?: string;
  maxPriceMultiplier?: number;
  pinnedPayTo?: string;
  expectedHost?: string;
  allowedHosts?: string[];
  expectedPayTo?: string;
  allowedPayTo?: string[];
  intentKey?: string;
  allowDuplicateRetry?: boolean;
  requireVerifiedBinding?: boolean;
  failMode?: "open" | "closed";
  ttlSeconds?: number;
  allowReview?: boolean;
}

export interface SpendGuardInspectResult {
  allowed: boolean;
  decision: "allow" | "deny" | "review" | null;
  reasonCodes: string[];
  signatureValid: boolean;
  receipt: ClearanceReceipt | null;
  receiptHash: string | null;
  bindingMode: ClearanceBindingMode | null;
  recommendedEip3009Nonce: string | null;
  standing: ClearanceStanding | null;
  intentBinding: ClearanceIntentBinding | null;
  deliveryEvidence: ClearanceDeliveryEvidence | null;
  accept: PaymentRequiredAcceptLike | null;
  request: Record<string, unknown> | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

const PAY_TO_ADDRESS = /^0x[0-9a-fA-F]{40}$/;

/** Normalize a hostname or URL to canonical lowercase ASCII (punycode). */
export function normalizeHostname(input: string): string | null {
  if (typeof input !== "string") return null;
  let value = input.trim().toLowerCase();
  if (!value) return null;
  if (value.includes("://")) {
    try {
      value = new URL(value).hostname;
    } catch {
      return null;
    }
  } else {
    value = value.replace(/\/.*$/, "");
  }
  value = value.replace(/\.$/, "");
  if (!value || value.length > 253) return null;
  if (/[\s/@?#\\:]/.test(value)) return null;
  const ascii = domainToASCII(value);
  if (!ascii) return null;
  const normalized = ascii.toLowerCase().replace(/\.$/, "");
  return normalized || null;
}

/** True when a hostname is non-ASCII or contains a punycode (xn--) label. */
export function isLookalikeHostname(input: string): boolean {
  const value = String(input ?? "").trim().toLowerCase();
  if (!value) return false;
  if (/[^\x00-\x7f]/.test(value)) return true;
  return value.split(".").some((label) => label.startsWith("xn--"));
}

/** Fold common single-character hostname confusables for lookalike detection. */
export function confusableHostFold(host: string): string {
  return host
    .toLowerCase()
    .replace(/rn/g, "m")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/i/g, "l")
    .replace(/5/g, "s");
}

export interface HostIntentResult {
  ok: boolean;
  host: string | null;
  reasons: string[];
}

/** Enforce the buyer's intended canonical hostname before any authorization is signed. */
export function evaluateHostIntent(input: {
  resourceUrl: string;
  expectedHost?: string;
  allowedHosts?: string[];
}): HostIntentResult {
  let url: URL;
  try {
    url = new URL(input.resourceUrl);
  } catch {
    return { ok: false, host: null, reasons: ["INTENT_HOST_MISMATCH"] };
  }
  const rawHost = url.hostname.toLowerCase().replace(/\.$/, "");
  const host = normalizeHostname(rawHost);
  if (!host) return { ok: false, host: null, reasons: ["INTENT_HOST_MISMATCH"] };
  const reasons: string[] = [];
  const expected = input.expectedHost ? normalizeHostname(input.expectedHost) : null;
  if (input.expectedHost && !expected) reasons.push("INTENT_HOST_MISMATCH");
  const allowed = (input.allowedHosts ?? [])
    .map((item) => normalizeHostname(item))
    .filter((item): item is string => item !== null);
  const explicitlyListed = (expected !== null && expected === host) || allowed.includes(host);
  if (isLookalikeHostname(rawHost) && !explicitlyListed) {
    reasons.push("HOMOGRAPH_HOST_DETECTED");
  }
  if (expected && host !== expected) {
    if (confusableHostFold(host) === confusableHostFold(expected)) reasons.push("HOMOGRAPH_HOST_DETECTED");
    else reasons.push("INTENT_HOST_MISMATCH");
  }
  if (allowed.length > 0 && !allowed.includes(host)) {
    if (allowed.some((candidate) => confusableHostFold(candidate) === confusableHostFold(host))) {
      reasons.push("HOMOGRAPH_HOST_DETECTED");
    } else {
      reasons.push("INTENT_HOST_MISMATCH");
    }
  }
  const unique = [...new Set(reasons)];
  return { ok: unique.length === 0, host, reasons: unique };
}

/** Enforce the buyer's intended recipient address before any authorization is signed. */
export function evaluatePayToIntent(input: {
  payTo: string;
  expectedPayTo?: string;
  allowedPayTo?: string[];
}): string[] {
  const reasons: string[] = [];
  const payTo = String(input.payTo ?? "").trim().toLowerCase();
  if (!PAY_TO_ADDRESS.test(payTo)) return ["INTENT_PAYTO_MISMATCH"];
  if (input.expectedPayTo) {
    const expected = input.expectedPayTo.trim().toLowerCase();
    if (!PAY_TO_ADDRESS.test(expected) || expected !== payTo) reasons.push("INTENT_PAYTO_MISMATCH");
  }
  const allowed = (input.allowedPayTo ?? []).map((item) => item.trim().toLowerCase()).filter(Boolean);
  if (allowed.length > 0 && !allowed.includes(payTo)) reasons.push("INTENT_PAYTO_MISMATCH");
  return [...new Set(reasons)];
}

/** Build the local settlement idempotency key for one payment intent. */
export function spendGuardSettlementKey(input: {
  intentKey?: string;
  canonicalResource: string;
  payTo: string;
  asset: string;
  amount: string;
}): string {
  const scope = input.intentKey?.trim() ? input.intentKey.trim() : input.canonicalResource;
  return [scope, input.payTo.toLowerCase(), input.asset.toLowerCase(), input.amount].join("|");
}

function decodeBase64Json(value: string): unknown {
  try {
    return JSON.parse(Buffer.from(value, "base64").toString("utf8")) as unknown;
  } catch {
    try {
      return JSON.parse(Buffer.from(value, "base64url").toString("utf8")) as unknown;
    } catch {
      return null;
    }
  }
}

/** Parse PAYMENT-REQUIRED from a 402 Response, a base64 header/body string, or a decoded object. */
export function parsePaymentRequired(input: unknown): PaymentRequiredLike | null {
  if (!input) return null;
  if (typeof input === "string") {
    const trimmed = input.trim();
    if (!trimmed) return null;
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as unknown;
        return isRecord(parsed) ? (parsed as PaymentRequiredLike) : null;
      } catch {
        return null;
      }
    }
    const decoded = decodeBase64Json(trimmed);
    return isRecord(decoded) ? (decoded as PaymentRequiredLike) : null;
  }
  const responseLike = input as { headers?: { get?: (name: string) => string | null }; status?: unknown };
  if (isRecord(input) && responseLike.headers && typeof responseLike.headers.get === "function" && "status" in input) {
    const response = input as unknown as Response;
    const header = response.headers.get("payment-required");
    if (header) {
      const decoded = decodeBase64Json(header);
      if (isRecord(decoded)) return decoded as PaymentRequiredLike;
    }
    return null;
  }
  if (isRecord(input)) {
    if (Array.isArray(input.accepts)) return input as PaymentRequiredLike;
    if (isRecord(input.paymentRequired)) return parsePaymentRequired(input.paymentRequired);
    if (typeof input.body === "string") return parsePaymentRequired(input.body);
    if (isRecord(input.body)) return parsePaymentRequired(input.body);
  }
  return null;
}

/** Parse a 402 fetch Response. Reads PAYMENT-REQUIRED first, then the JSON body clone. */
export async function parsePaymentRequiredResponse(response: Response): Promise<PaymentRequiredLike | null> {
  const fromHeader = parsePaymentRequired(response);
  if (fromHeader) return fromHeader;
  try {
    const body = await response.clone().json();
    return parsePaymentRequired(body);
  } catch {
    return null;
  }
}

export function selectBaseAccept(
  paymentRequired: PaymentRequiredLike,
  options: { network?: string; asset?: string; maxAmountAtomic?: string } = {}
): { accept: PaymentRequiredAcceptLike | null; reason: string | null } {
  const network = options.network ?? SPEND_GUARD_BASE_NETWORK;
  const asset = (options.asset ?? SPEND_GUARD_BASE_USDC).toLowerCase();
  const accepts = Array.isArray(paymentRequired.accepts) ? paymentRequired.accepts : [];
  for (const accept of accepts) {
    if (!accept || typeof accept !== "object") continue;
    if (String(accept.network ?? "") !== network) continue;
    if (String(accept.asset ?? "").toLowerCase() !== asset) continue;
    const rawAmount = accept.amount ?? accept.maxAmountRequired;
    if (rawAmount == null || !/^\d+$/.test(String(rawAmount).trim())) continue;
    const payTo = accept.payTo ?? accept.recipient;
    if (typeof payTo !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(payTo)) continue;
    if (options.maxAmountAtomic) {
      try {
        if (BigInt(String(rawAmount).trim()) > BigInt(options.maxAmountAtomic)) {
          return { accept, reason: "PRICE_ABOVE_CAP" };
        }
      } catch {
        return { accept: null, reason: "PRICE_ABOVE_CAP" };
      }
    }
    return { accept, reason: null };
  }
  return { accept: null, reason: "NO_BASE_USDC_ACCEPT" };
}

export interface SpendGuardClient {
  inspect(input: unknown, overrides?: InspectOverrides): Promise<SpendGuardInspectResult>;
  require(input: unknown, overrides?: InspectOverrides): Promise<SpendGuardInspectResult & { receipt: ClearanceReceipt }>;
  verifyReceipt(
    receipt: ClearanceReceipt,
    expected?: Partial<ClearanceReceiptPayment> & { now?: number }
  ): Promise<{ valid: boolean; signatureValid: boolean; reasons: string[] }>;
  getSignerKeys(): Promise<Array<string>>;
}

async function resolveSignerKeys(options: SpendGuardOptions, fetchImpl: typeof fetch): Promise<string[]> {
  if (options.publicKey) {
    return Array.isArray(options.publicKey) ? options.publicKey : [options.publicKey];
  }
  const base = options.signersUrl ?? "https://valid8tion.xyz";
  const signers = await fetchClearanceSigners(base, fetchImpl);
  return signers.map((item) => item.publicKey);
}

/**
 * Autonomous agent wallet/framework spend guard. Parses PAYMENT-REQUIRED, requests a
 * Valid8 Pre-Settlement Clearance Receipt, verifies policy, price cap, payTo binding,
 * sanctions status, and the Ed25519 signature before EIP-3009 / Permit2 signing.
 */
export function createSpendGuardClient(options: SpendGuardOptions = {}): SpendGuardClient {
  const baseUrl = (options.baseUrl ?? "https://quicksilveralgo.com").replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? (() => Date.now());
  const ledger = new Map<string, number>();
  const ledgerTtlMs = Math.max(1_000, options.ledgerTtlMs ?? 10 * 60_000);
  const ledgerMaxEntries = Math.max(1, options.ledgerMaxEntries ?? 1_000);

  function pruneLedger(): void {
    const current = now();
    for (const [key, expiresAt] of ledger) {
      if (expiresAt <= current) ledger.delete(key);
    }
    while (ledger.size > ledgerMaxEntries) {
      const oldest = ledger.keys().next().value;
      if (oldest === undefined) break;
      ledger.delete(oldest);
    }
  }

  function recordLedger(key: string): void {
    pruneLedger();
    if (ledger.size >= ledgerMaxEntries) {
      const oldest = ledger.keys().next().value;
      if (oldest !== undefined) ledger.delete(oldest);
    }
    ledger.set(key, now() + ledgerTtlMs);
  }

  async function getSignerKeys(): Promise<string[]> {
    try {
      return await resolveSignerKeys(options, fetchImpl);
    } catch {
      return [];
    }
  }

  async function inspect(input: unknown, overrides: InspectOverrides = {}): Promise<SpendGuardInspectResult> {
    const paymentRequired =
      input instanceof Response || (isRecord(input) && typeof (input as { headers?: unknown }).headers === "object" && "status" in input)
        ? await parsePaymentRequiredResponse(input as Response)
        : parsePaymentRequired(input);
    const fail = (reasonCodes: string[], accept: PaymentRequiredAcceptLike | null = null): SpendGuardInspectResult => ({
      allowed: false,
      decision: null,
      reasonCodes,
      signatureValid: false,
      receipt: null,
      receiptHash: null,
      bindingMode: null,
      recommendedEip3009Nonce: null,
      standing: null,
      intentBinding: null,
      deliveryEvidence: null,
      accept,
      request: null,
    });
    if (!paymentRequired) return fail(["PAYMENT_REQUIRED_MALFORMED"]);
    const { accept, reason } = selectBaseAccept(paymentRequired, {
      network: options.network,
      asset: options.asset,
      maxAmountAtomic: overrides.maxAmountAtomic ?? options.maxAmountAtomic,
    });
    if (!accept) return fail([reason ?? "NO_BASE_USDC_ACCEPT"]);
    if (reason) return fail([reason], accept);

    const payer = overrides.payer ?? options.payer;
    if (!payer || !/^0x[0-9a-fA-F]{40}$/.test(payer)) {
      return fail(["PAYER_REQUIRED"], accept);
    }
    const resourceUrl =
      overrides.resource ??
      (typeof accept.resource === "string" ? accept.resource : undefined) ??
      (typeof paymentRequired.resource === "string"
        ? paymentRequired.resource
        : isRecord(paymentRequired.resource) && typeof paymentRequired.resource.url === "string"
          ? paymentRequired.resource.url
          : undefined);
    if (!resourceUrl || !/^https:\/\//i.test(resourceUrl)) return fail(["RESOURCE_REQUIRED"], accept);
    const amount = String(accept.amount ?? accept.maxAmountRequired ?? "").trim();
    const payTo = String(accept.payTo ?? accept.recipient ?? "");
    const asset = String(accept.asset ?? "");
    const network = String(accept.network ?? "");
    const scheme = String(accept.scheme ?? "exact");
    const hostIntent = evaluateHostIntent({
      resourceUrl,
      expectedHost: overrides.expectedHost ?? options.expectedHost,
      allowedHosts: overrides.allowedHosts ?? options.allowedHosts,
    });
    if (!hostIntent.ok) return fail(hostIntent.reasons, accept);
    const payToIntent = evaluatePayToIntent({
      payTo,
      expectedPayTo: overrides.expectedPayTo ?? options.expectedPayTo,
      allowedPayTo: overrides.allowedPayTo ?? options.allowedPayTo,
    });
    if (payToIntent.length > 0) return fail(payToIntent, accept);
    const paymentFlow = overrides.paymentFlow ?? "eip3009";
    const payloadHash = overrides.payloadHash ?? `0x${hashHex(canonicalJson({ accept, resourceUrl }))}`;
    const requirementsHash = overrides.requirementsHash ?? `0x${hashHex(canonicalJson(accept))}`;
    const authorizationNonce =
      overrides.authorizationNonce ?? `sg_${randomBytes(16).toString("hex")}`;
    const paymentNonce = overrides.paymentNonce ?? options.paymentNonce;
    const authorizationHash = overrides.authorizationHash ?? options.authorizationHash;
    const expectedHost = overrides.expectedHost ?? options.expectedHost;
    const requestBody = {
      network,
      payer,
      payTo,
      asset,
      amount,
      resource: resourceUrl,
      scheme,
      paymentFlow,
      payloadHash,
      requirementsHash,
      authorizationNonce,
      ...(paymentNonce ? { paymentNonce } : {}),
      ...(authorizationHash ? { authorizationHash } : {}),
      ...(expectedHost ? { expectedHost } : {}),
      ...(options.policyId ? { policyId: options.policyId } : {}),
      policy: {
        ...(options.maxAmountAtomic || overrides.maxAmountAtomic
          ? { maxAmount: overrides.maxAmountAtomic ?? options.maxAmountAtomic }
          : {}),
        ...(options.maxPriceMultiplier != null || overrides.maxPriceMultiplier != null
          ? { maxPriceMultiplier: overrides.maxPriceMultiplier ?? options.maxPriceMultiplier }
          : {}),
        ...(options.requireVerifiedBinding != null || overrides.requireVerifiedBinding != null
          ? { requireVerifiedBinding: overrides.requireVerifiedBinding ?? options.requireVerifiedBinding }
          : {}),
        ...(options.failMode || overrides.failMode ? { failMode: overrides.failMode ?? options.failMode } : {}),
        ...(options.ttlSeconds || overrides.ttlSeconds ? { ttlSeconds: overrides.ttlSeconds ?? options.ttlSeconds } : {}),
      },
    };
    const intentKey = (overrides.intentKey ?? options.intentKey ?? "").trim();
    const allowDuplicateRetry = overrides.allowDuplicateRetry ?? options.allowDuplicateRetry ?? false;
    let canonicalResource = resourceUrl;
    try {
      canonicalResource = new URL(resourceUrl).toString();
    } catch {
      // Resource URL was already validated above.
    }
    const settlementKey = spendGuardSettlementKey({
      intentKey,
      canonicalResource,
      payTo,
      asset,
      amount,
    });
    pruneLedger();
    if (!allowDuplicateRetry && ledger.has(settlementKey)) {
      return { ...fail(["DUPLICATE_SETTLEMENT_RETRY_BLOCKED"], accept), request: requestBody };
    }
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      ...integratorHeaders(options.integrator),
    };
    if (options.apiKey) headers["x-valid8-key"] = options.apiKey;
    if (options.wallet) headers["x-valid8-wallet"] = options.wallet;
    let receipt: ClearanceReceipt | null = null;
    try {
      const response = await fetchImpl(`${baseUrl}/api/x402/clearance/issue`, {
        method: "POST",
        headers,
        body: JSON.stringify(requestBody),
      });
      const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      if (!response.ok || !isRecord(body?.receipt)) {
        const code = typeof body?.error === "string" ? body.error : `clearance_http_${response.status}`;
        return { ...fail([code], accept), request: requestBody };
      }
      receipt = body.receipt as unknown as ClearanceReceipt;
    } catch {
      return { ...fail(["CLEARANCE_UNAVAILABLE"], accept), request: requestBody };
    }

    const reasons: string[] = [];
    const decision = receipt.policy?.decision ?? null;
    if (decision === "deny") reasons.push(...(receipt.policy?.reasons?.length ? receipt.policy.reasons : ["policy_denied"]));
    else if (decision === "review" && !(overrides.allowReview ?? options.allowReview ?? false)) {
      reasons.push("policy_review_required");
    } else if (decision !== "allow" && decision !== "review") {
      reasons.push("policy_decision_missing");
    }

    const screening = receipt.screening ?? {};
    for (const key of ["payer", "payTo", "contract"]) {
      const status = String((screening as Record<string, unknown>)[key] ?? "unavailable");
      if (status === "match") reasons.push(`sanctions_match_${key}`);
      else if (status === "flagged") reasons.push(`threat_flag_${key}`);
      else if (status === "unavailable" && (options.failMode ?? overrides.failMode) === "closed") {
        reasons.push(`screening_unavailable_${key}`);
      }
    }
    if (receipt.identity && (receipt.identity as Record<string, unknown>).recipientDrift === true) {
      reasons.push("payto_drift");
    }
    if (receipt.standing?.ofacStatus === "flagged") {
      reasons.push("standing_ofac_flagged");
    }
    if (receipt.intentBinding?.status === "mismatched") {
      reasons.push("INTENT_BINDING_MISMATCHED");
    }
    if (receipt.receiptHash && computeClearanceReceiptHash(receipt).toLowerCase() !== receipt.receiptHash.toLowerCase()) {
      reasons.push("receipt_hash_mismatch");
    }
    const expectedReceiptHash = overrides.expectedReceiptHash ?? options.expectedReceiptHash;
    if (expectedReceiptHash) {
      if (!receipt.receiptHash) reasons.push("receipt_hash_missing");
      else if (receipt.receiptHash.toLowerCase() !== expectedReceiptHash.toLowerCase()) {
        reasons.push("RECEIPT_HASH_MISMATCH");
      }
    }
    if (options.pinnedPayTo && payTo.toLowerCase() !== options.pinnedPayTo.toLowerCase()) {
      reasons.push("PINNED_PAYTO_MISMATCH");
    }
    if (overrides.pinnedPayTo && payTo.toLowerCase() !== overrides.pinnedPayTo.toLowerCase()) {
      reasons.push("PINNED_PAYTO_MISMATCH");
    }
    const cap = overrides.maxAmountAtomic ?? options.maxAmountAtomic;
    if (cap != null) {
      try {
        if (BigInt(amount) > BigInt(cap)) reasons.push("PRICE_ABOVE_CAP");
      } catch {
        reasons.push("PRICE_ABOVE_CAP");
      }
    }

    let signatureValid = false;
    const verifySignature = options.verifySignature !== false;
    if (verifySignature) {
      const keys = await getSignerKeys();
      const sig = verifyClearanceReceipt(receipt, keys);
      signatureValid = sig.valid;
      if (!sig.valid) reasons.push(sig.reason ?? "SIGNATURE_INVALID");
    }
    const binding = checkClearanceReceiptBinding(receipt, {
      network,
      payer,
      payTo,
      asset,
      amount,
      resource: resourceUrl,
      scheme,
      paymentFlow,
      payloadHash,
      requirementsHash,
      authorizationNonce,
      ...(paymentNonce ? { paymentNonce } : {}),
      ...(authorizationHash ? { authorizationHash } : {}),
      ...(expectedHost ? { expectedHost } : {}),
      ...(expectedReceiptHash ? { receiptHash: expectedReceiptHash } : {}),
      now: now(),
    });
    if (!binding.ok) reasons.push(...binding.reasons);

    const uniqueReasons = [...new Set(reasons)];
    const allowed = uniqueReasons.length === 0;
    if (allowed) recordLedger(settlementKey);
    const bindingMetadata = clearanceBindingMetadata(receipt);
    return {
      allowed,
      decision,
      reasonCodes: uniqueReasons,
      signatureValid,
      receipt,
      receiptHash: receipt.receiptHash ?? null,
      bindingMode: bindingMetadata.bindingMode,
      recommendedEip3009Nonce: bindingMetadata.recommendedEip3009Nonce,
      standing: receipt.standing ?? null,
      intentBinding: receipt.intentBinding ?? null,
      deliveryEvidence: receipt.deliveryEvidence ?? null,
      accept,
      request: requestBody,
    };
  }

  return {
    inspect,
    async require(input, overrides) {
      const result = await inspect(input, overrides);
      if (!result.allowed || !result.receipt) {
        throw new SpendGuardError({
          code: "spend_guard_denied",
          message: `Spend guard blocked signing: ${result.reasonCodes.join(", ") || "unknown"}`,
          reasonCodes: result.reasonCodes,
          decision: result.decision,
          receipt: result.receipt,
        });
      }
      return result as SpendGuardInspectResult & { receipt: ClearanceReceipt };
    },
    async verifyReceipt(receipt, expected = {}) {
      const keys = await getSignerKeys();
      const sig = verifyClearanceReceipt(receipt, keys);
      const binding = checkClearanceReceiptBinding(receipt, { ...expected, now: expected.now ?? now() });
      return {
        valid: sig.valid && binding.ok,
        signatureValid: sig.valid,
        reasons: [...(sig.valid ? [] : [sig.reason ?? "signature_invalid"]), ...binding.reasons],
      };
    },
    getSignerKeys,
  };
}

export { loadEd25519PublicKey as loadPublicKey };
