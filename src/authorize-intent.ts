import {
  clearanceBindingMetadata,
  computeClearanceReceiptHash,
  fetchClearanceSigners,
  verifyClearanceReceipt,
  type ClearanceBindingMode,
  type ClearanceDeliveryEvidence,
  type ClearanceIntentBinding,
  type ClearanceReceipt,
  type ClearanceStanding,
} from "./clearance.js";
import { parsePaymentRequired, parsePaymentRequiredResponse, type PaymentRequiredLike } from "./spend-guard.js";
import type { ReceiptFirstV2Receipt } from "./receipt-first-v2.js";

export const AUTHORIZE_INTENT_BASE_NETWORK = "eip155:8453";
export const AUTHORIZE_INTENT_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const AUTHORIZE_INTENT_PRICE_USDC = "0.005";

export interface AuthorizePaymentIntentInput {
  /** Hostname the buyer or agent intends to pay. */
  expectedHost: string;
  /** Full resource URL being paid for. */
  resource: string;
  /** Recipient address from the 402 challenge. */
  payTo: string;
  /** Token address. Defaults to Base USDC. */
  asset?: string;
  /** Maximum integer base-unit amount (USDC atomic units, 6 decimals). */
  maxAmount: string;
  /** Optional bytes32 EIP-3009 nonce bound into the signed receipt. */
  paymentNonce?: string;
  /** Optional logical intent identifier. */
  intentKey?: string;
  /** Chain ID. Defaults to 8453 (Base Mainnet). */
  chainId?: number;
  /** Optional exact x402 accepted terms pinned by the v2 receipt-first termsHash. */
  accepted?: Record<string, unknown>;
}

export interface AuthorizePaymentIntentOptions {
  /** Valid8 API origin. Defaults to https://quicksilveralgo.com. */
  baseUrl?: string;
  /** Valid $VLD8 v8_live_ API key for zero per-call fees. Sent as X-Valid8-Key. */
  apiKey?: string;
  /** Optional $VLD8 wallet header. */
  wallet?: string;
  /** Optional offline Ed25519 signer public key(s). */
  publicKey?: string | string[];
  /** Valid8 origin for signer discovery. Defaults to https://valid8tion.xyz. */
  signersUrl?: string;
  /** Verify the Ed25519 receipt signature locally. Defaults to true. */
  verifySignature?: boolean;
  fetchImpl?: typeof fetch;
}

export interface AuthorizePaymentIntentResult {
  receipt: ClearanceReceipt;
  receiptHash: string | null;
  bindingMode: ClearanceBindingMode;
  recommendedEip3009Nonce: string | null;
  standing: ClearanceStanding | null;
  intentBinding: ClearanceIntentBinding | null;
  deliveryEvidence: ClearanceDeliveryEvidence | null;
  signatureValid: boolean;
  status: number;
  /** True when the x402 v2 PAID header indicated settlement. */
  paid: boolean;
  paymentRequired?: PaymentRequiredLike | null;
  /** Additive x402 receipt-first v2 receipt issued by current Valid8 servers. */
  receiptV2?: ReceiptFirstV2Receipt | null;
  x402ReceiptV2?: {
    receipt: ReceiptFirstV2Receipt;
    receiptDigest: string;
    accepted: Record<string, unknown>;
    authorization: Record<string, unknown>;
    policyVersion: string;
    policyUrl: string;
  } | null;
}

export class AuthorizePaymentIntentError extends Error {
  code: string;
  status: number | null;
  paymentRequired: PaymentRequiredLike | null;
  receipt: ClearanceReceipt | null;
  constructor(input: {
    code: string;
    message: string;
    status?: number | null;
    paymentRequired?: PaymentRequiredLike | null;
    receipt?: ClearanceReceipt | null;
  }) {
    super(input.message);
    this.name = "AuthorizePaymentIntentError";
    this.code = input.code;
    this.status = input.status ?? null;
    this.paymentRequired = input.paymentRequired ?? null;
    this.receipt = input.receipt ?? null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/**
 * Request a flagship Valid8 payment-intent authorization from
 * POST /api/x402/authorize-intent. With a valid $VLD8 v8_live_ key the call is
 * zero-per-call-fee; otherwise the endpoint responds with an x402 v2 Base USDC
 * challenge ($0.005) surfaced on AuthorizePaymentIntentError.paymentRequired.
 */
export async function authorizePaymentIntent(
  input: AuthorizePaymentIntentInput,
  options: AuthorizePaymentIntentOptions = {}
): Promise<AuthorizePaymentIntentResult> {
  const baseUrl = (options.baseUrl ?? "https://quicksilveralgo.com").replace(/\/+$/, "");
  const fetchImpl = options.fetchImpl ?? fetch;
  const body = {
    expectedHost: input.expectedHost,
    resource: input.resource,
    payTo: input.payTo,
    asset: input.asset ?? AUTHORIZE_INTENT_BASE_USDC,
    maxAmount: input.maxAmount,
    ...(input.paymentNonce ? { paymentNonce: input.paymentNonce } : {}),
    ...(input.intentKey ? { intentKey: input.intentKey } : {}),
    ...(input.accepted ? { accepted: input.accepted } : {}),
    chainId: input.chainId ?? 8453,
  };
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json",
  };
  if (options.apiKey) headers["x-valid8-key"] = options.apiKey;
  if (options.wallet) headers["x-valid8-wallet"] = options.wallet;

  let response: Response;
  try {
    response = await fetchImpl(`${baseUrl}/api/x402/authorize-intent`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
    });
  } catch {
    throw new AuthorizePaymentIntentError({
      code: "authorize_intent_unavailable",
      message: "Valid8 authorize-intent endpoint is unreachable.",
    });
  }

  if (response.status === 402) {
    const paymentRequired =
      (await parsePaymentRequiredResponse(response)) ?? parsePaymentRequired(response);
    throw new AuthorizePaymentIntentError({
      code: options.apiKey ? "tier_threshold_not_met" : "payment_required",
      message:
        "Valid8 authorize-intent requires x402 v2 Base USDC payment ($0.005) or a valid $VLD8 v8_live_ API key.",
      status: 402,
      paymentRequired,
    });
  }

  const parsed = (await response.json().catch(() => null)) as Record<string, unknown> | null;
  if (!response.ok || !isRecord(parsed?.receipt)) {
    const code = typeof parsed?.error === "string" ? parsed.error : `authorize_intent_http_${response.status}`;
    throw new AuthorizePaymentIntentError({
      code,
      message: typeof parsed?.message === "string" ? parsed.message : `Valid8 authorize-intent returned HTTP ${response.status}.`,
      status: response.status,
    });
  }

  const receipt = parsed.receipt as unknown as ClearanceReceipt;
  const receiptHash =
    typeof parsed.receiptHash === "string"
      ? parsed.receiptHash
      : typeof receipt.receiptHash === "string"
        ? receipt.receiptHash
        : null;

  if (receipt.receiptHash && computeClearanceReceiptHash(receipt).toLowerCase() !== receipt.receiptHash.toLowerCase()) {
    throw new AuthorizePaymentIntentError({
      code: "receipt_hash_mismatch",
      message: "Receipt hash does not match the canonical receipt payload.",
      status: response.status,
      receipt,
    });
  }
  if (receiptHash && receipt.receiptHash && receiptHash.toLowerCase() !== receipt.receiptHash.toLowerCase()) {
    throw new AuthorizePaymentIntentError({
      code: "receipt_hash_mismatch",
      message: "Response receiptHash does not match the signed receipt.",
      status: response.status,
      receipt,
    });
  }

  let signatureValid = true;
  if (options.verifySignature !== false) {
    let keys: string[] = [];
    if (options.publicKey) {
      keys = Array.isArray(options.publicKey) ? options.publicKey : [options.publicKey];
    } else {
      try {
        keys = (await fetchClearanceSigners(options.signersUrl ?? "https://valid8tion.xyz", fetchImpl)).map(
          (item) => item.publicKey
        );
      } catch {
        keys = [];
      }
    }
    const check = verifyClearanceReceipt(receipt, keys);
    signatureValid = check.valid;
    if (!check.valid) {
      throw new AuthorizePaymentIntentError({
        code: check.reason ?? "signature_invalid",
        message: `Clearance receipt signature verification failed: ${check.reason ?? "signature_invalid"}`,
        status: response.status,
        receipt,
      });
    }
  }

  const derivedBinding = clearanceBindingMetadata({
    receiptHash: receipt.receiptHash ?? receiptHash ?? "",
    payment: receipt.payment,
  });
  const bindingMode: ClearanceBindingMode =
    parsed.bindingMode === "nonce_first_fallback" || parsed.bindingMode === "receipt_first_eip3009_nonce"
      ? parsed.bindingMode
      : derivedBinding.bindingMode;
  const recommendedEip3009Nonce =
    bindingMode === "receipt_first_eip3009_nonce"
      ? typeof parsed.recommendedEip3009Nonce === "string"
        ? parsed.recommendedEip3009Nonce
        : (receipt.receiptHash ?? receiptHash)
      : null;
  return {
    receipt,
    receiptHash: receipt.receiptHash ?? receiptHash,
    bindingMode,
    recommendedEip3009Nonce,
    standing: receipt.standing ?? (isRecord(parsed.standing) ? (parsed.standing as unknown as ClearanceStanding) : null),
    intentBinding:
      receipt.intentBinding ??
      (isRecord(parsed.intentBinding) ? (parsed.intentBinding as unknown as ClearanceIntentBinding) : null),
    deliveryEvidence:
      receipt.deliveryEvidence ??
      (isRecord(parsed.deliveryEvidence)
        ? (parsed.deliveryEvidence as unknown as ClearanceDeliveryEvidence)
        : null),
    signatureValid,
    status: response.status,
    paid: Boolean(response.headers?.get?.("payment-response")),
    paymentRequired: null,
    receiptV2: isRecord(parsed.receiptV2) ? (parsed.receiptV2 as unknown as ReceiptFirstV2Receipt) : null,
    x402ReceiptV2: isRecord(parsed.x402ReceiptV2)
      ? (parsed.x402ReceiptV2 as unknown as NonNullable<AuthorizePaymentIntentResult["x402ReceiptV2"]>)
      : null,
  };
}
