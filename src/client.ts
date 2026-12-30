import { getAddress, zeroAddress, type Hex } from "viem";
import {
  VALID8_RECEIPT_HEADER,
  VALID8_X402_RECEIPT_EXTENSION,
  decodeBase64Json,
  deliveryReceiptTypedData,
  hashBody,
  hashDeliveryReceipt,
  isDeliveryReceiptV2,
  parseOfficialX402Receipt,
  parseReceiptEnvelope,
  receiptPayer,
  serializeDeliveryReceipt,
  verifyOfficialX402Receipt,
  verifySellerSignature,
  type OfficialX402SignedReceipt,
  type Valid8Account,
} from "./receipt.js";
import {
  createNonDeliveryProofNonce,
  signNonDeliveryProof,
  type NonDeliveryFailureReason,
  type SignedNonDeliveryProof,
} from "./non-delivery.js";
import { integratorHeaders } from "./attribution.js";
import {
  SafeUrlError,
  VALID8_API_TIMEOUT_MS,
  VALID8_TARGET_TIMEOUT_MS,
  assertPublicHttpsUrl,
  safeFetch,
} from "./safe-fetch.js";

export type AgentIdInput = bigint | number | string;

export type Valid8CircuitBreakerCode =
  | "agent_unresolved"
  | "health_unavailable"
  | "invalid_health_response"
  | "agent_not_found"
  | "agent_offline"
  | "agent_spoofed"
  | "agent_blocked"
  | "score_below_minimum";

export interface Valid8Warning {
  code: string;
  message: string;
  agentId?: string | null;
  details?: Record<string, unknown>;
}

export interface Valid8ReceiptAttachment {
  ok: boolean;
  error?: string;
  message?: string;
  receiptDigest?: string;
  witnessSig?: string | null;
  easUid?: string | null;
  easAttestationUid?: string | null;
  easUrl?: string | null;
  verifyUrl?: string;
  buyerSig?: Hex;
  sellerSig?: Hex;
  /** Official x402 Offer & Receipt extension receipt from PAYMENT-RESPONSE, when present. */
  officialReceipt?: OfficialX402SignedReceipt | null;
  officialReceiptVerified?: boolean | null;
  officialReceiptSigner?: string | null;
}

export type Valid8FetchResponse = Response & {
  valid8?: Valid8ReceiptAttachment;
  receiptVerifyUrl?: string;
  nonDeliveryProof?: SignedNonDeliveryProof;
};

export interface Valid8NonDeliveryProofDefaults {
  agentId?: AgentIdInput;
  seller?: string;
  paymentNetwork?: string;
  asset?: string;
  amount?: bigint | number | string;
  transactionHash?: string;
}

export interface Valid8RequestOptions {
  agentId?: AgentIdInput;
  endpoint?: string;
  minScore?: number;
  failClosed?: boolean;
  submitReceipt?: boolean;
  skipHealthCheck?: boolean;
  /** Integrator id sent as X-Valid8-Integrator on Valid8 API requests. */
  integrator?: string;
}

export interface Valid8FetchOptions {
  baseUrl?: string;
  buyerAccount: Valid8Account;
  minScore?: number;
  failClosed?: boolean;
  submitReceipt?: boolean;
  fetchImpl?: typeof fetch;
  agentId?: AgentIdInput;
  endpoint?: string;
  healthBaseUrl?: string;
  anchorToEas?: boolean;
  verifySettlement?: boolean;
  onWarning?: (warning: Valid8Warning) => void;
  warn?: (warning: Valid8Warning) => void;
  onReceipt?: (result: Valid8ReceiptAttachment) => void;
  /** Opt in to a signed Valid8tionNonDeliveryProof when a paid request fails. Defaults to false. */
  generateNonDeliveryProof?: boolean;
  nonDeliveryProofDefaults?: Valid8NonDeliveryProofDefaults;
  /** Integrator id sent as X-Valid8-Integrator on Valid8 API requests. */
  integrator?: string;
}

export type Valid8Fetch = (
  input: RequestInfo | URL,
  init?: RequestInit,
  options?: Valid8RequestOptions
) => Promise<Valid8FetchResponse>;

export interface Valid8CircuitBreakerErrorInit {
  code: Valid8CircuitBreakerCode;
  message: string;
  agentId?: string | null;
  status?: string | null;
  score?: number | null;
  minScore: number;
  reasons?: string[];
  decision?: string | null;
}

export class Valid8CircuitBreakerError extends Error {
  readonly code: Valid8CircuitBreakerCode;
  readonly agentId: string | null;
  readonly status: string | null;
  readonly score: number | null;
  readonly minScore: number;
  readonly reasons: string[];
  readonly decision: string | null;

  constructor(init: Valid8CircuitBreakerErrorInit) {
    super(init.message);
    this.name = "Valid8CircuitBreakerError";
    this.code = init.code;
    this.agentId = init.agentId ?? null;
    this.status = init.status ?? null;
    this.score = init.score ?? null;
    this.minScore = init.minScore;
    this.reasons = init.reasons ?? [];
    this.decision = init.decision ?? null;
  }

  toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      code: this.code,
      message: this.message,
      agentId: this.agentId,
      status: this.status,
      score: this.score,
      minScore: this.minScore,
      reasons: this.reasons,
      decision: this.decision,
    };
  }
}

interface AgentHealth {
  agentId: string;
  score: number | null;
  status: string | null;
  decision: string | null;
  spoofed: boolean;
  offline: boolean;
  reasons: string[];
}

const DEAD_STATUSES = new Set(["offline", "unreachable", "down", "no endpoints", "poor"]);
const DEFAULT_BASE_URL = "https://valid8tion.xyz";
const DEFAULT_HEALTH_BASE_URL = "https://quicksilveralgo.com";

function trimBase(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function normalizeAgentId(value: unknown): string | null {
  if (typeof value === "bigint") return value >= 0n ? value.toString() : null;
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) return BigInt(trimmed).toString();
  }
  return null;
}

function inputUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function agentIdFromUrl(rawUrl: string): string | null {
  try {
    const url = new URL(rawUrl);
    for (const key of ["agentId", "agent_id", "agent"]) {
      const id = normalizeAgentId(url.searchParams.get(key));
      if (id) return id;
    }
    const match = url.pathname.match(/\/(?:agents?)\/(\d+)(?:\/|$)/i);
    if (match) return normalizeAgentId(match[1]);
  } catch {
    return null;
  }
  return null;
}

function unwrapHealthBody(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const record = body as Record<string, unknown>;
  for (const key of ["data", "agent", "health"]) {
    const nested = record[key];
    if (nested && typeof nested === "object" && !Array.isArray(nested)) {
      return nested as Record<string, unknown>;
    }
  }
  return record;
}

function parseHealth(agentId: string, raw: Record<string, unknown>): AgentHealth {
  const scoreNumber = Number(raw.score);
  const score =
    raw.score == null || raw.score === "" || !Number.isFinite(scoreNumber) ? null : scoreNumber;
  const statusRaw = raw.status ?? raw.statusLabel ?? raw.status_label ?? raw.health;
  const status = typeof statusRaw === "string" ? statusRaw : null;
  const decisionRaw = raw.decision ?? raw.verdict;
  let decision = typeof decisionRaw === "string" ? decisionRaw.trim().toUpperCase() : null;
  if (decision === "GO") decision = "NO_KNOWN_ISSUES";
  else if (decision === "CAUTION") decision = "REVIEW";
  else if (decision === "AVOID") decision = "BLOCK";
  const offerCheck =
    raw.offerCheck && typeof raw.offerCheck === "object" && !Array.isArray(raw.offerCheck)
      ? (raw.offerCheck as Record<string, unknown>)
      : null;
  const reasons: string[] = [];
  if (Array.isArray(raw.reasons)) {
    for (const reason of raw.reasons) {
      if (typeof reason === "string" && reason.trim()) reasons.push(reason.trim());
    }
  }
  if (typeof raw.reason === "string" && raw.reason.trim()) reasons.push(raw.reason.trim());
  const payToMatch = raw.payToMatch ?? offerCheck?.matchesAgentWallet;
  const spoofed =
    raw.spoofed === true ||
    raw.payToMismatch === true ||
    payToMatch === false ||
    raw.agentWalletBinding === "mismatch" ||
    (decision === "BLOCK" && reasons.some((reason) => /payto|spoof|mismatch/i.test(reason)));
  const statusLower = (status ?? "").trim().toLowerCase();
  const offline =
    raw.offline === true ||
    raw.endpointFailing === true ||
    raw.endpoint_failing === true ||
    DEAD_STATUSES.has(statusLower);
  return { agentId, score, status, decision, spoofed, offline, reasons };
}

function evaluateHealth(
  health: AgentHealth,
  minScore: number
): { block: boolean; code?: Valid8CircuitBreakerCode; message: string; reasons: string[] } {
  const reasons = [...health.reasons];
  if (health.spoofed) reasons.push("Valid8 reports a payment identity mismatch or spoof block.");
  if (health.offline) reasons.push(`Agent status is ${health.status ?? "offline"}.`);
  if (health.decision === "BLOCK" && !health.spoofed && !health.offline) {
    reasons.push("Valid8 pre-payment decision is BLOCK.");
  }
  if (health.score == null) reasons.push(`No Valid8 score is available; minScore is ${minScore}.`);
  else if (health.score < minScore) reasons.push(`Score ${health.score} is below minScore ${minScore}.`);

  if (health.spoofed) {
    return {
      block: true,
      code: "agent_spoofed",
      message: `Valid8 circuit breaker blocked agent ${health.agentId}: spoofed or mismatched payment identity.`,
      reasons,
    };
  }
  if (health.offline) {
    return {
      block: true,
      code: "agent_offline",
      message: `Valid8 circuit breaker blocked agent ${health.agentId}: endpoint is offline (${health.status ?? "offline"}).`,
      reasons,
    };
  }
  if (health.decision === "BLOCK") {
    return {
      block: true,
      code: "agent_blocked",
      message: `Valid8 circuit breaker blocked agent ${health.agentId}: pre-payment decision is BLOCK.`,
      reasons,
    };
  }
  if (health.score == null || health.score < minScore) {
    return {
      block: true,
      code: "score_below_minimum",
      message:
        health.score == null
          ? `Valid8 circuit breaker blocked agent ${health.agentId}: no score is available (minScore ${minScore}).`
          : `Valid8 circuit breaker blocked agent ${health.agentId}: score ${health.score} is below minScore ${minScore}.`,
      reasons,
    };
  }
  return { block: false, message: "Agent passed the Valid8 circuit breaker.", reasons };
}

async function fetchAgentHealth(
  agentId: string,
  healthBaseUrl: string,
  fetchImpl: typeof fetch,
  integrator?: string
): Promise<AgentHealth> {
  const healthUrl = `${healthBaseUrl}/api/v1/agents/${encodeURIComponent(agentId)}/health`;
  const headers = { accept: "application/json", ...integratorHeaders(integrator) };
  let response: Response;
  try {
    response = await safeFetch(
      fetchImpl,
      healthUrl,
      { method: "GET", headers },
      VALID8_API_TIMEOUT_MS
    );
    if (response.status === 404) {
      response = await safeFetch(
        fetchImpl,
        `${healthBaseUrl}/api/v1/agents/${encodeURIComponent(agentId)}`,
        { method: "GET", headers },
        VALID8_API_TIMEOUT_MS
      );
    }
  } catch {
    throw new Valid8CircuitBreakerError({
      code: "health_unavailable",
      message: "Valid8 health check could not be reached.",
      agentId,
      minScore: 0,
    });
  }
  if (response.status === 404) {
    throw new Valid8CircuitBreakerError({
      code: "agent_not_found",
      message: `Valid8 has no indexed agent ${agentId}.`,
      agentId,
      minScore: 0,
    });
  }
  if (!response.ok) {
    throw new Valid8CircuitBreakerError({
      code: "health_unavailable",
      message: `Valid8 health check returned HTTP ${response.status}.`,
      agentId,
      minScore: 0,
    });
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Valid8CircuitBreakerError({
      code: "invalid_health_response",
      message: "Valid8 health check did not return valid JSON.",
      agentId,
      minScore: 0,
    });
  }
  const record = unwrapHealthBody(body);
  if (!record) {
    throw new Valid8CircuitBreakerError({
      code: "invalid_health_response",
      message: "Valid8 health check returned an unexpected payload.",
      agentId,
      minScore: 0,
    });
  }
  return parseHealth(agentId, record);
}

function findExtensionEnvelope(value: unknown): unknown {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const extensions = record.extensions;
  if (extensions && typeof extensions === "object" && !Array.isArray(extensions)) {
    const extension = (extensions as Record<string, unknown>)[VALID8_X402_RECEIPT_EXTENSION];
    if (extension !== undefined) return extension;
  }
  if (record[VALID8_X402_RECEIPT_EXTENSION] !== undefined) {
    return record[VALID8_X402_RECEIPT_EXTENSION];
  }
  return null;
}

async function readReceiptEnvelopeRaw(response: Response): Promise<unknown> {
  const header = response.headers.get(VALID8_RECEIPT_HEADER);
  if (header) return header;
  for (const headerName of ["PAYMENT-RESPONSE"]) {
    const raw = response.headers.get(headerName);
    if (!raw) continue;
    try {
      const extension = findExtensionEnvelope(decodeBase64Json(raw));
      if (extension) return extension;
    } catch {
      // Ignore unrelated payment response headers.
    }
  }
  try {
    const body = (await response.clone().json()) as unknown;
    return findExtensionEnvelope(body);
  } catch {
    return null;
  }
}

function attachToResponse(
  response: Response,
  attachment: Valid8ReceiptAttachment
): Valid8FetchResponse {
  try {
    Object.defineProperty(response, "valid8", {
      value: attachment,
      configurable: true,
      enumerable: true,
    });
    if (attachment.verifyUrl) {
      Object.defineProperty(response, "receiptVerifyUrl", {
        value: attachment.verifyUrl,
        configurable: true,
        enumerable: true,
      });
      try {
        response.headers.set("X-Valid8-Receipt-Verify-Url", attachment.verifyUrl);
      } catch {
        // Some runtimes expose immutable response headers. The attached fields still carry the URL.
      }
    }
  } catch {
    // Never fail the caller's response because metadata could not be attached.
  }
  return response as Valid8FetchResponse;
}

interface ProcessReceiptContext {
  buyerAccount: Valid8Account;
  baseUrl: string;
  fetchImpl: typeof fetch;
  anchorToEas?: boolean;
  verifySettlement?: boolean;
  warn: (warning: Valid8Warning) => void;
  onReceipt?: (result: Valid8ReceiptAttachment) => void;
  integrator?: string;
}

async function processReceipt(
  response: Response,
  context: ProcessReceiptContext
): Promise<Valid8ReceiptAttachment | null> {
  const officialReceipt = parseOfficialX402Receipt(response);
  let officialReceiptVerified: boolean | null = null;
  let officialReceiptSigner: string | null = null;
  if (officialReceipt) {
    const verified = await verifyOfficialX402Receipt(officialReceipt);
    officialReceiptVerified = verified.valid;
    officialReceiptSigner = verified.signer;
  }
  const raw = await readReceiptEnvelopeRaw(response);
  if (raw == null) {
    if (!officialReceipt) return null;
    return {
      ok: true,
      officialReceipt,
      officialReceiptVerified,
      officialReceiptSigner,
    };
  }
  const envelope = parseReceiptEnvelope(raw);
  if (!envelope) {
    context.warn({
      code: "invalid_receipt_envelope",
      message: "The seller receipt header or extension is not a valid receipt envelope.",
    });
    return {
      ok: false,
      error: "invalid_receipt_envelope",
      message: "The seller receipt header or extension is not a valid receipt envelope.",
    };
  }
  const { receipt, sellerSig } = envelope;
  let buyerAddress: string;
  try {
    buyerAddress = getAddress(context.buyerAccount.address);
  } catch {
    context.warn({
      code: "buyer_account_invalid",
      message: "buyerAccount.address is not a valid address.",
    });
    return {
      ok: false,
      error: "buyer_account_invalid",
      message: "buyerAccount.address is not a valid address.",
    };
  }
  const expectedPayer = receiptPayer(receipt);
  if (expectedPayer !== buyerAddress) {
    context.warn({
      code: "buyer_mismatch",
      message: "The seller receipt payer does not match buyerAccount.address.",
      details: { receiptBuyer: expectedPayer, buyerAccount: buyerAddress },
    });
    return {
      ok: false,
      error: "buyer_mismatch",
      message: "The seller receipt payer does not match buyerAccount.address.",
      sellerSig,
    };
  }
  const sellerCheck = await verifySellerSignature(receipt, sellerSig);
  if (!sellerCheck.valid) {
    const errorCode =
      sellerCheck.reason && sellerCheck.reason.startsWith("RECEIPT_")
        ? sellerCheck.reason.toLowerCase()
        : "seller_signature_invalid";
    context.warn({
      code: errorCode,
      message:
        errorCode === "seller_signature_invalid"
          ? "The seller signature did not verify for the receipt seller."
          : `The seller receipt failed verification: ${sellerCheck.reason}.`,
      details: { reason: sellerCheck.reason },
    });
    return {
      ok: false,
      error: errorCode,
      message:
        errorCode === "seller_signature_invalid"
          ? "The seller signature did not verify for the receipt seller."
          : `The seller receipt failed verification: ${sellerCheck.reason}.`,
      sellerSig,
    };
  }
  const responseBytes = new Uint8Array(await response.clone().arrayBuffer());
  const responseHash = hashBody(responseBytes);
  if (responseHash.toLowerCase() !== receipt.responseHash.toLowerCase()) {
    context.warn({
      code: "response_hash_mismatch",
      message: "The response body hash does not match the seller-signed receipt.",
      details: { expected: receipt.responseHash, actual: responseHash },
    });
    return {
      ok: false,
      error: "response_hash_mismatch",
      message: "The response body hash does not match the seller-signed receipt.",
      sellerSig,
    };
  }

  const buyerSig = await context.buyerAccount.signTypedData(
    deliveryReceiptTypedData(receipt) as never
  );
  const v2 = isDeliveryReceiptV2(receipt);
  const payload: Record<string, unknown> = v2
    ? {
        v: 2,
        version: "2",
        receipt: serializeDeliveryReceipt(receipt),
        payerSignature: buyerSig,
        sellerSignature: sellerSig,
      }
    : {
        version: 1,
        receipt: serializeDeliveryReceipt(receipt),
        buyerSig,
        sellerSig,
      };
  if (officialReceipt) payload.officialX402Receipt = officialReceipt;
  if (typeof context.anchorToEas === "boolean") payload.anchorToEas = context.anchorToEas;
  if (typeof context.verifySettlement === "boolean") {
    payload.verifySettlement = context.verifySettlement;
  }

  let submitResponse: Response;
  try {
    submitResponse = await safeFetch(
      context.fetchImpl,
      `${context.baseUrl}/api/x402/receipts`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
          ...integratorHeaders(context.integrator),
        },
        body: JSON.stringify(payload),
      },
      VALID8_API_TIMEOUT_MS
    );
  } catch {
    context.warn({
      code: "receipt_submission_failed",
      message: "Could not reach the Valid8 receipt API. The paid response is unchanged.",
    });
    return {
      ok: false,
      error: "receipt_submission_failed",
      message: "Could not reach the Valid8 receipt API. The paid response is unchanged.",
      buyerSig,
      sellerSig,
    };
  }
  const submitBody = (await submitResponse.json().catch(() => null)) as Record<
    string,
    unknown
  > | null;
  if (!submitResponse.ok) {
    const code =
      submitBody && typeof submitBody.error === "string" ? submitBody.error : "receipt_rejected";
    const message =
      submitBody && typeof submitBody.message === "string"
        ? submitBody.message
        : `Valid8 receipt API returned HTTP ${submitResponse.status}.`;
    context.warn({
      code,
      message,
      details: { status: submitResponse.status },
    });
    return { ok: false, error: code, message, buyerSig, sellerSig };
  }
  if (!submitBody || typeof submitBody !== "object") {
    context.warn({
      code: "receipt_response_invalid",
      message: "Valid8 receipt API returned an unexpected response.",
    });
    return {
      ok: false,
      error: "receipt_response_invalid",
      message: "Valid8 receipt API returned an unexpected response.",
      buyerSig,
      sellerSig,
    };
  }
  const digest =
    typeof submitBody.receiptDigest === "string"
      ? submitBody.receiptDigest
      : hashDeliveryReceipt(receipt);
  const witnessSig = typeof submitBody.witnessSig === "string" ? submitBody.witnessSig : null;
  const easUid =
    typeof submitBody.easUid === "string"
      ? submitBody.easUid
      : typeof submitBody.easAttestationUid === "string"
        ? submitBody.easAttestationUid
        : null;
  const easUrl =
    typeof submitBody.easUrl === "string"
      ? submitBody.easUrl
      : easUid
        ? `https://base.easscan.org/attestation/view/${easUid}`
        : null;
  const verifyUrl =
    typeof submitBody.verifyUrl === "string"
      ? submitBody.verifyUrl
      : `${context.baseUrl}/receipts?q=${encodeURIComponent(digest)}`;
  const attachment: Valid8ReceiptAttachment = {
    ok: true,
    receiptDigest: digest,
    witnessSig,
    easUid,
    easAttestationUid: easUid,
    easUrl,
    verifyUrl,
    buyerSig,
    sellerSig,
    officialReceipt: officialReceipt ?? null,
    officialReceiptVerified,
    officialReceiptSigner,
  };
  try {
    context.onReceipt?.(attachment);
  } catch {
    // A user callback must not fail the paid response.
  }
  return attachment;
}

interface CircuitBreakerContext {
  targetUrl: string;
  agentId?: AgentIdInput;
  endpoint?: string;
  minScore: number;
  failClosed: boolean;
  healthBaseUrl: string;
  fetchImpl: typeof fetch;
  warn: (warning: Valid8Warning) => void;
  integrator?: string;
}

function decodePaymentHeader(response: Response, names: string[]): Record<string, unknown> | null {
  for (const name of names) {
    const raw = response.headers.get(name);
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      // Try base64 JSON below.
    }
    try {
      const decoded = decodeBase64Json(raw);
      if (decoded && typeof decoded === "object" && !Array.isArray(decoded)) {
        return decoded as Record<string, unknown>;
      }
    } catch {
      // Ignore unrelated headers.
    }
  }
  return null;
}

function readAddress(value: unknown): string | undefined {
  return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value.trim())
    ? value.trim().toLowerCase()
    : undefined;
}

function readBytes32(value: unknown): string | undefined {
  return typeof value === "string" && /^0x[0-9a-fA-F]{64}$/.test(value.trim())
    ? value.trim().toLowerCase()
    : undefined;
}

function readAmount(value: unknown): string | undefined {
  if (typeof value === "bigint") return value >= 0n ? value.toString() : undefined;
  if (typeof value === "number") return Number.isSafeInteger(value) && value >= 0 ? String(value) : undefined;
  if (typeof value === "string" && /^\d+$/.test(value.trim())) return value.trim();
  return undefined;
}

function paymentDefaultsFromHeaders(response: Response | undefined) {
  if (!response) return {};
  const paymentRequired = decodePaymentHeader(response, ["PAYMENT-REQUIRED", "X-PAYMENT-REQUIRED"]);
  const paymentResponse = decodePaymentHeader(response, ["PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE"]);
  const acceptsFirst = (() => {
    for (const source of [paymentRequired, paymentResponse]) {
      const accepts = source?.accepts;
      if (Array.isArray(accepts) && accepts.length > 0 && accepts[0] && typeof accepts[0] === "object") {
        return accepts[0] as Record<string, unknown>;
      }
      if (source && typeof source === "object") return source;
    }
    return null;
  })();
  const seller =
    readAddress(acceptsFirst?.payTo) ??
    readAddress(acceptsFirst?.pay_to) ??
    readAddress(paymentResponse?.payTo) ??
    readAddress(paymentResponse?.seller);
  const asset =
    readAddress(acceptsFirst?.asset) ??
    readAddress(paymentResponse?.asset);
  const amount =
    readAmount(acceptsFirst?.maxAmountRequired) ??
    readAmount(acceptsFirst?.amount) ??
    readAmount(paymentResponse?.amount);
  const transactionHash =
    readBytes32(paymentResponse?.transaction) ??
    readBytes32(paymentResponse?.transactionHash) ??
    readBytes32(paymentResponse?.txHash);
  return { seller, asset, amount, transactionHash };
}

function failureReasonFromError(error: unknown): NonDeliveryFailureReason {
  const name = error instanceof Error ? error.name : "";
  const message = error instanceof Error ? error.message : String(error ?? "");
  if (/abort|timeout|timed out/i.test(name) || /timeout|timed out/i.test(message)) return "timeout";
  return "connection_refused";
}

function attachProofToResponse(response: Response, proof: SignedNonDeliveryProof): void {
  try {
    Object.defineProperty(response, "nonDeliveryProof", {
      value: proof,
      configurable: true,
      enumerable: true,
    });
  } catch {
    // Response metadata attachment must never fail the paid request.
  }
}

function attachProofToError(error: unknown, proof: SignedNonDeliveryProof): void {
  if (!error || typeof error !== "object") return;
  try {
    Object.defineProperty(error, "nonDeliveryProof", {
      value: proof,
      configurable: true,
      enumerable: true,
    });
  } catch {
    // Error metadata attachment must never replace the original error.
  }
}

async function runCircuitBreaker(context: CircuitBreakerContext): Promise<void> {
  let agentId = normalizeAgentId(context.agentId) ?? agentIdFromUrl(context.targetUrl);
  if (!agentId) {
    const endpoint = context.endpoint?.trim() || context.targetUrl;
    try {
      const lookupUrl = `${context.healthBaseUrl}/api/valid8/lookup?q=${encodeURIComponent(endpoint)}`;
      const lookupResponse = await safeFetch(
        context.fetchImpl,
        lookupUrl,
        { method: "GET", headers: { accept: "application/json", ...integratorHeaders(context.integrator) } },
        VALID8_API_TIMEOUT_MS
      );
      if (lookupResponse.ok) {
        const lookupBody = (await lookupResponse.json().catch(() => null)) as Record<
          string,
          unknown
        > | null;
        agentId = normalizeAgentId(
          lookupBody?.agentId ?? lookupBody?.agent_id ?? lookupBody?.id
        );
      }
    } catch {
      agentId = null;
    }
  }
  if (!agentId) {
    const error = new Valid8CircuitBreakerError({
      code: "agent_unresolved",
      message: "Could not resolve a Valid8 agentId for this request.",
      minScore: context.minScore,
    });
    if (context.failClosed) throw error;
    context.warn({ code: error.code, message: error.message });
    return;
  }

  let health: AgentHealth;
  try {
    health = await fetchAgentHealth(agentId, context.healthBaseUrl, context.fetchImpl, context.integrator);
  } catch (caught) {
    const code =
      caught instanceof Valid8CircuitBreakerError ? caught.code : "health_unavailable";
    const message =
      caught instanceof Error ? caught.message : "Valid8 health check is unavailable.";
    const error = new Valid8CircuitBreakerError({
      code,
      message,
      agentId,
      minScore: context.minScore,
    });
    if (context.failClosed) throw error;
    context.warn({ code: error.code, message: error.message, agentId });
    return;
  }

  const verdict = evaluateHealth(health, context.minScore);
  if (!verdict.block) return;
  const error = new Valid8CircuitBreakerError({
    code: verdict.code ?? "agent_blocked",
    message: verdict.message,
    agentId,
    status: health.status,
    score: health.score,
    minScore: context.minScore,
    reasons: verdict.reasons,
    decision: health.decision,
  });
  if (context.failClosed) throw error;
  context.warn({
    code: error.code,
    message: error.message,
    agentId,
    details: {
      status: health.status,
      score: health.score,
      minScore: context.minScore,
      reasons: verdict.reasons,
    },
  });
}

export interface Valid8CircuitBreakerRequestOptions extends Valid8RequestOptions {
  agentIds?: AgentIdInput[];
}

export interface WithValid8CircuitBreakerOptions {
  /** Use the batch precheck endpoint when the caller passes agentIds. Defaults to false. */
  batch?: boolean;
  /** Block the request when Valid8 is unreachable or returns a blocking decision. Defaults to true. */
  failClosed?: boolean;
  minScore?: number;
  baseUrl?: string;
  healthBaseUrl?: string;
  fetchImpl?: typeof fetch;
  agentId?: AgentIdInput;
  agentIds?: AgentIdInput[];
  endpoint?: string;
  /** Extra headers sent to the batch precheck endpoint, e.g. a precheck payment header. */
  precheckHeaders?: Record<string, string>;
  onWarning?: (warning: Valid8Warning) => void;
  warn?: (warning: Valid8Warning) => void;
  /** Optional viem account. When set, receipt co-signing matches createValid8Fetch. */
  buyerAccount?: Valid8Account;
  submitReceipt?: boolean;
  anchorToEas?: boolean;
  verifySettlement?: boolean;
  onReceipt?: (result: Valid8ReceiptAttachment) => void;
  generateNonDeliveryProof?: boolean;
  nonDeliveryProofDefaults?: Valid8NonDeliveryProofDefaults;
  /** Integrator id sent as X-Valid8-Integrator on Valid8 API requests. */
  integrator?: string;
}

export type Valid8GuardedFetch = (
  input: RequestInfo | URL,
  init?: RequestInit,
  options?: Valid8CircuitBreakerRequestOptions
) => Promise<Valid8FetchResponse>;

const BATCH_PRECHECK_MAX_IDS = 50;

function normalizeAgentIdList(values: AgentIdInput[]): string[] | null {
  if (!Array.isArray(values) || values.length === 0) return null;
  const ids: string[] = [];
  for (const value of values) {
    const id = normalizeAgentId(value);
    if (!id) return null;
    if (!ids.includes(id)) ids.push(id);
  }
  return ids.length > 0 ? ids : null;
}

interface BatchPrecheckContext {
  agentIds: string[];
  healthBaseUrl: string;
  fetchImpl: typeof fetch;
  headers?: Record<string, string>;
  failClosed: boolean;
  minScore: number;
  warn: (warning: Valid8Warning) => void;
}

function batchVerdictClass(record: Record<string, unknown>): "allow" | "block" | "unknown" {
  const declared = record.verdictClass;
  if (declared === "allow" || declared === "block" || declared === "unknown") return declared;
  const verdict = typeof record.verdict === "string" ? record.verdict.trim().toLowerCase() : "";
  if (verdict === "go") return "allow";
  if (verdict === "avoid") return "block";
  return "unknown";
}

async function runBatchPrecheck(context: BatchPrecheckContext): Promise<void> {
  const blocked: { agentId: string; status: string | null; verdict: string | null }[] = [];
  const unknown: { agentId: string; status: string | null; verdict: string | null }[] = [];

  const fail = (code: Valid8CircuitBreakerCode, message: string, reasons: string[]): void => {
    const error = new Valid8CircuitBreakerError({
      code,
      message,
      minScore: context.minScore,
      reasons,
      decision: code === "agent_blocked" ? "BLOCK" : "UNKNOWN",
    });
    if (context.failClosed) throw error;
    context.warn({ code: error.code, message: error.message, details: { reasons } });
  };

  for (let offset = 0; offset < context.agentIds.length; offset += BATCH_PRECHECK_MAX_IDS) {
    const chunk = context.agentIds.slice(offset, offset + BATCH_PRECHECK_MAX_IDS);
    const encoded: number[] = [];
    for (const id of chunk) {
      const value = Number(id);
      if (!Number.isSafeInteger(value) || String(value) !== id) {
        fail(
          "agent_unresolved",
          `Agent ID ${id} is outside the integer range accepted by the batch precheck.`,
          chunk
        );
        encoded.length = 0;
        break;
      }
      encoded.push(value);
    }
    if (encoded.length !== chunk.length) {
      if (!context.failClosed) continue;
      return;
    }
    let response: Response;
    try {
      response = await safeFetch(
        context.fetchImpl,
        `${context.healthBaseUrl}/api/x402/precheck/batch`,
        {
          method: "POST",
          headers: {
            accept: "application/json",
            "content-type": "application/json",
            ...(context.headers ?? {}),
          },
          body: JSON.stringify({ agentIds: encoded }),
        },
        VALID8_API_TIMEOUT_MS
      );
    } catch {
      fail("health_unavailable", "Valid8 batch precheck could not be reached.", chunk);
      if (!context.failClosed) continue;
      return;
    }
    if (!response.ok) {
      fail(
        "health_unavailable",
        `Valid8 batch precheck returned HTTP ${response.status}.`,
        chunk
      );
      if (!context.failClosed) continue;
      return;
    }
    let body: Record<string, unknown> | null = null;
    try {
      const parsed = (await response.json()) as unknown;
      body = parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      body = null;
    }
    const rawResults = body?.results;
    if (!Array.isArray(rawResults)) {
      fail(
        "invalid_health_response",
        "Valid8 batch precheck returned an unexpected payload.",
        chunk
      );
      if (!context.failClosed) continue;
      return;
    }
    const byAgent = new Map<string, Record<string, unknown>>();
    for (const item of rawResults) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const record = item as Record<string, unknown>;
      const id = normalizeAgentId(record.agentId ?? record.agent_id);
      if (id) byAgent.set(id, record);
    }
    for (const agentId of chunk) {
      const record = byAgent.get(agentId);
      if (!record) {
        unknown.push({ agentId, status: null, verdict: null });
        continue;
      }
      const verdictClass = batchVerdictClass(record);
      const status = typeof record.status === "string" ? record.status : null;
      const verdict = typeof record.verdict === "string" ? record.verdict : null;
      if (verdictClass === "block") blocked.push({ agentId, status, verdict });
      else if (verdictClass === "unknown") unknown.push({ agentId, status, verdict });
    }
  }

  if (blocked.length > 0) {
    const reasons = blocked.map(
      (item) => `Agent ${item.agentId} returned pre-payment decision ${item.verdict ?? "BLOCK"}.`
    );
    fail(
      "agent_blocked",
      `Valid8 circuit breaker blocked ${blocked.length} agent(s): pre-payment decision is BLOCK.`,
      reasons
    );
    if (context.failClosed) return;
  }
  if (unknown.length > 0) {
    const reasons = unknown.map(
      (item) => `Agent ${item.agentId} has no confirmed pre-payment decision.`
    );
    fail(
      "health_unavailable",
      `Valid8 circuit breaker could not confirm ${unknown.length} agent(s) before payment.`,
      reasons
    );
  }
}

/** Wrap fetch with a Valid8 pre-payment circuit breaker and automatic receipt co-signing. */
export function createValid8Fetch(options: Valid8FetchOptions): Valid8Fetch {
  if (
    !options.buyerAccount ||
    typeof options.buyerAccount.signTypedData !== "function" ||
    !options.buyerAccount.address
  ) {
    throw new Error("createValid8Fetch requires buyerAccount with address and signTypedData.");
  }
  const baseUrl = trimBase(options.baseUrl ?? DEFAULT_BASE_URL) || DEFAULT_BASE_URL;
  const healthBaseUrl =
    trimBase(options.healthBaseUrl ?? DEFAULT_HEALTH_BASE_URL) || DEFAULT_HEALTH_BASE_URL;
  const fetchImpl = options.fetchImpl ?? fetch;
  const defaultMinScore = options.minScore ?? 60;
  const defaultFailClosed = options.failClosed ?? true;
  const defaultSubmitReceipt = options.submitReceipt ?? true;
  const generateNonDeliveryProof = options.generateNonDeliveryProof === true;
  const nonDeliveryDefaults = options.nonDeliveryProofDefaults ?? {};
  const warningHook = options.onWarning ?? options.warn;
  const warn = (warning: Valid8Warning) => {
    try {
      if (warningHook) warningHook(warning);
      else console.warn(`[valid8tion-x402] ${warning.code}: ${warning.message}`);
    } catch {
      // Warning hooks must not break the caller's request.
    }
  };

  return async function valid8Fetch(
    input: RequestInfo | URL,
    init?: RequestInit,
    requestOptions: Valid8RequestOptions = {}
  ): Promise<Valid8FetchResponse> {
    const targetUrl = inputUrl(input);
    const minScore = requestOptions.minScore ?? defaultMinScore;
    rejectUnsafeTarget(targetUrl, minScore);
    const failClosed = requestOptions.failClosed ?? defaultFailClosed;
    const submitReceipt = requestOptions.submitReceipt ?? defaultSubmitReceipt;
    if (!requestOptions.skipHealthCheck) {
      await runCircuitBreaker({
        targetUrl,
        agentId: requestOptions.agentId ?? options.agentId,
        endpoint: requestOptions.endpoint ?? options.endpoint,
        minScore,
        failClosed,
        healthBaseUrl,
        fetchImpl,
        warn,
        integrator: requestOptions.integrator ?? options.integrator,
      });
    }
    const buildNonDeliveryProof = async (
      status: number,
      failureReason: NonDeliveryFailureReason,
      response?: Response
    ): Promise<SignedNonDeliveryProof | null> => {
      if (!generateNonDeliveryProof) return null;
      try {
        const headerDefaults = paymentDefaultsFromHeaders(response);
        const resolvedAgentId = normalizeAgentId(
          nonDeliveryDefaults.agentId ??
            requestOptions.agentId ??
            options.agentId ??
            agentIdFromUrl(targetUrl)
        );
        if (!resolvedAgentId) return null;
        const payer = getAddress(options.buyerAccount.address);
        const proof = {
          agentId: resolvedAgentId,
          payer,
          seller: nonDeliveryDefaults.seller ?? headerDefaults.seller ?? zeroAddress,
          resource: targetUrl,
          paymentNetwork: nonDeliveryDefaults.paymentNetwork ?? "eip155:8453",
          asset: nonDeliveryDefaults.asset ?? headerDefaults.asset ?? zeroAddress,
          amount: nonDeliveryDefaults.amount ?? headerDefaults.amount ?? 0n,
          transactionHash:
            nonDeliveryDefaults.transactionHash ??
            headerDefaults.transactionHash ??
            (`0x${"00".repeat(32)}` as Hex),
          requestHash: hashBody(init?.body ?? ""),
          httpStatus: status,
          failureReason,
          observedAt: BigInt(Math.floor(Date.now() / 1000)),
          nonce: createNonDeliveryProofNonce(),
        };
        return await signNonDeliveryProof(proof, options.buyerAccount);
      } catch (caught) {
        warn({
          code: "non_delivery_proof_failed",
          message:
            caught instanceof Error
              ? caught.message
              : "The signed non-delivery proof could not be generated.",
        });
        return null;
      }
    };

    let response: Response;
    try {
      response = await safeFetch(fetchImpl, input, init, VALID8_TARGET_TIMEOUT_MS);
    } catch (caught) {
      const proof = await buildNonDeliveryProof(0, failureReasonFromError(caught));
      if (proof) attachProofToError(caught, proof);
      throw caught;
    }
    if (response.status >= 500) {
      const proof = await buildNonDeliveryProof(response.status, "http_5xx", response);
      if (proof) attachProofToResponse(response, proof);
    }
    if (!submitReceipt) return response;
    let attachment: Valid8ReceiptAttachment | null = null;
    try {
      attachment = await processReceipt(response, {
        buyerAccount: options.buyerAccount,
        baseUrl,
        fetchImpl,
        anchorToEas: options.anchorToEas,
        verifySettlement: options.verifySettlement,
        warn,
        onReceipt: options.onReceipt,
        integrator: requestOptions.integrator ?? options.integrator,
      });
    } catch (caught) {
      const message =
        caught instanceof Error
          ? caught.message
          : "Receipt processing failed. The paid response is unchanged.";
      warn({ code: "receipt_processing_failed", message });
      attachment = { ok: false, error: "receipt_processing_failed", message };
    }
    return attachment ? attachToResponse(response, attachment) : response;
  };
}

/**
 * One-line wrapper over an existing fetch implementation. Runs the Valid8 precheck
 * before the wrapped request is allowed to pay or continue to a paid seller.
 * Single targets use the live agent check. With { batch: true } and agentIds, it
 * calls POST https://quicksilveralgo.com/api/x402/precheck/batch in chunks of 50.
 * When buyerAccount is provided, receipt co-signing behaves like createValid8Fetch.
 */
export function withValid8CircuitBreaker(
  fetchImpl: typeof fetch,
  options: WithValid8CircuitBreakerOptions = {}
): Valid8GuardedFetch {
  if (typeof fetchImpl !== "function") {
    throw new Error("withValid8CircuitBreaker requires a fetch implementation.");
  }
  const underlyingFetch = options.fetchImpl ?? fetchImpl;
  const healthBaseUrl =
    trimBase(options.healthBaseUrl ?? DEFAULT_HEALTH_BASE_URL) || DEFAULT_HEALTH_BASE_URL;
  const defaultFailClosed = options.failClosed ?? true;
  const defaultMinScore = options.minScore ?? 60;
  const warningHook = options.onWarning ?? options.warn;
  const warn = (warning: Valid8Warning) => {
    try {
      if (warningHook) warningHook(warning);
      else console.warn(`[valid8tion-x402] ${warning.code}: ${warning.message}`);
    } catch {
      // Warning hooks must not affect the caller's request.
    }
  };

  const valid8Fetch = options.buyerAccount
    ? createValid8Fetch({
        baseUrl: options.baseUrl,
        buyerAccount: options.buyerAccount,
        minScore: defaultMinScore,
        failClosed: defaultFailClosed,
        submitReceipt: options.submitReceipt ?? true,
        fetchImpl: underlyingFetch,
        agentId: options.agentId,
        endpoint: options.endpoint,
        healthBaseUrl,
        anchorToEas: options.anchorToEas,
        verifySettlement: options.verifySettlement,
        onWarning: warningHook,
        warn: options.warn,
        onReceipt: options.onReceipt,
        generateNonDeliveryProof: options.generateNonDeliveryProof,
        nonDeliveryProofDefaults: options.nonDeliveryProofDefaults,
        integrator: options.integrator,
      })
    : null;

  return async function guardedFetch(
    input: RequestInfo | URL,
    init?: RequestInit,
    requestOptions: Valid8CircuitBreakerRequestOptions = {}
  ): Promise<Valid8FetchResponse> {
    const targetUrl = inputUrl(input);
    const failClosed = requestOptions.failClosed ?? defaultFailClosed;
    const minScore = requestOptions.minScore ?? defaultMinScore;
    rejectUnsafeTarget(targetUrl, minScore);
    if (requestOptions.skipHealthCheck) {
      return safeFetch(underlyingFetch, input, init, VALID8_TARGET_TIMEOUT_MS);
    }

    const rawBatchIds = requestOptions.agentIds ?? options.agentIds;
    const useBatch = Boolean(options.batch && Array.isArray(rawBatchIds) && rawBatchIds.length > 0);

    if (useBatch && rawBatchIds) {
      const batchIds = normalizeAgentIdList(rawBatchIds);
      if (!batchIds) {
        const error = new Valid8CircuitBreakerError({
          code: "agent_unresolved",
          message: "Could not resolve valid Valid8 agentIds for this request.",
          minScore,
          decision: "UNKNOWN",
        });
        if (failClosed) throw error;
        warn({ code: error.code, message: error.message });
      } else {
        await runBatchPrecheck({
          agentIds: batchIds,
          healthBaseUrl,
          fetchImpl: underlyingFetch,
          headers: {
            ...(options.precheckHeaders ?? {}),
            ...integratorHeaders(requestOptions.integrator ?? options.integrator),
          },
          failClosed,
          minScore,
          warn,
        });
      }
      if (valid8Fetch) {
        const { agentIds: _agentIds, ...rest } = requestOptions;
        return valid8Fetch(input, init, { ...rest, skipHealthCheck: true });
      }
      return safeFetch(underlyingFetch, input, init, VALID8_TARGET_TIMEOUT_MS);
    }

    if (valid8Fetch) {
      const { agentIds: _agentIds, ...rest } = requestOptions;
      return valid8Fetch(input, init, rest);
    }

    await runCircuitBreaker({
      targetUrl,
      agentId: requestOptions.agentId ?? options.agentId,
      endpoint: requestOptions.endpoint ?? options.endpoint,
      minScore,
      failClosed,
      healthBaseUrl,
      fetchImpl: underlyingFetch,
      warn,
      integrator: requestOptions.integrator ?? options.integrator,
    });
    return safeFetch(underlyingFetch, input, init, VALID8_TARGET_TIMEOUT_MS);
  };
}

/**
 * Run the buyer pre-payment check for one URL without sending the paid request.
 * Used by the axios auto-attach helper. Fail-closed by default.
 */
export async function precheckValid8Request(
  url: string,
  options: WithValid8CircuitBreakerOptions = {},
  requestOptions: Valid8CircuitBreakerRequestOptions = {}
): Promise<void> {
  const targetUrl = typeof url === "string" ? url : inputUrl(url as RequestInfo | URL);
  const failClosed = requestOptions.failClosed ?? options.failClosed ?? true;
  const minScore = requestOptions.minScore ?? options.minScore ?? 60;
  rejectUnsafeTarget(targetUrl, minScore);
  if (requestOptions.skipHealthCheck) return;
  const warningHook = options.onWarning ?? options.warn;
  const warn = (warning: Valid8Warning) => {
    try {
      if (warningHook) warningHook(warning);
      else console.warn(`[valid8tion-x402] ${warning.code}: ${warning.message}`);
    } catch {
      // Warning hooks must not affect the caller's request.
    }
  };
  const healthBaseUrl =
    trimBase(options.healthBaseUrl ?? DEFAULT_HEALTH_BASE_URL) || DEFAULT_HEALTH_BASE_URL;
  const fetchImpl = options.fetchImpl ?? fetch;
  const integrator = requestOptions.integrator ?? options.integrator;
  const rawBatchIds = requestOptions.agentIds ?? options.agentIds;
  if (options.batch && Array.isArray(rawBatchIds) && rawBatchIds.length > 0) {
    const batchIds = normalizeAgentIdList(rawBatchIds);
    if (!batchIds) {
      const error = new Valid8CircuitBreakerError({
        code: "agent_unresolved",
        message: "Could not resolve valid Valid8 agentIds for this request.",
        minScore,
        decision: "UNKNOWN",
      });
      if (failClosed) throw error;
      warn({ code: error.code, message: error.message });
      return;
    }
    await runBatchPrecheck({
      agentIds: batchIds,
      healthBaseUrl,
      fetchImpl,
      headers: {
        ...(options.precheckHeaders ?? {}),
        ...integratorHeaders(integrator),
      },
      failClosed,
      minScore,
      warn,
    });
    return;
  }
  await runCircuitBreaker({
    targetUrl,
    agentId: requestOptions.agentId ?? options.agentId,
    endpoint: requestOptions.endpoint ?? options.endpoint,
    minScore,
    failClosed,
    healthBaseUrl,
    fetchImpl,
    warn,
    integrator,
  });
}

function rejectUnsafeTarget(targetUrl: string, minScore: number): void {
  try {
    assertPublicHttpsUrl(targetUrl);
  } catch (caught) {
    if (caught instanceof SafeUrlError) {
      throw new Valid8CircuitBreakerError({
        code: "health_unavailable",
        message: "The request URL was rejected.",
        minScore,
        reasons: [caught.code],
      });
    }
    throw caught;
  }
}
