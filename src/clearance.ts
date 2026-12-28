import { createHash, createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { domainToASCII } from "node:url";

/** Offline Ed25519 verification for Valid8 Pre-Settlement Clearance Receipts. */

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

export interface ClearanceReceipt {
  receiptId: string;
  issuedAt: string;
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

export function verifyClearanceReceipt(
  receipt: ClearanceReceipt,
  publicKeys: Array<string | KeyObject>
): { valid: boolean; reason: string | null; keyId: string | null } {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return { valid: false, reason: "receipt_malformed", keyId: null };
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
  const { signature: _signature, ...unsigned } = receipt;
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
  const { signature: _signature, receiptHash: _receiptHash, ...unsigned } = receipt;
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
  }
): { ok: boolean; expired: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const nowMs = expected.now ?? Date.now();
  const expires = Date.parse(receipt.expiresAt ?? "");
  const expired = !Number.isFinite(expires) || expires <= nowMs;
  if (expired) reasons.push("receipt_expired");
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
