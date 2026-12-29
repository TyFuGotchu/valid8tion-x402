import {
  bytesToHex,
  getAddress,
  hashTypedData,
  recoverTypedDataAddress,
  verifyTypedData,
  type Address,
  type Hex,
} from "viem";
import type { ReceiptVerificationClient, Valid8Account } from "./receipt.js";

/** Shared v2 EIP-712 domain. No verifying contract is set. */
export const NON_DELIVERY_PROOF_DOMAIN = {
  name: "Valid8tionReceipt",
  version: "2",
  chainId: 8453,
} as const;

export const NON_DELIVERY_PROOF_PRIMARY_TYPE = "Valid8tionNonDeliveryProof" as const;

export const NON_DELIVERY_PROOF_TYPES = {
  Valid8tionNonDeliveryProof: [
    { name: "agentId", type: "uint256" },
    { name: "payer", type: "address" },
    { name: "seller", type: "address" },
    { name: "resource", type: "string" },
    { name: "paymentNetwork", type: "string" },
    { name: "asset", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "transactionHash", type: "bytes32" },
    { name: "requestHash", type: "bytes32" },
    { name: "httpStatus", type: "uint16" },
    { name: "failureReason", type: "string" },
    { name: "observedAt", type: "uint64" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

export const NON_DELIVERY_FAILURE_REASONS = [
  "timeout",
  "http_5xx",
  "empty_response",
  "invalid_payload",
  "connection_refused",
] as const;

export type NonDeliveryFailureReason = (typeof NON_DELIVERY_FAILURE_REASONS)[number];

export interface NonDeliveryProof {
  agentId: bigint;
  payer: Address;
  seller: Address;
  resource: string;
  paymentNetwork: string;
  asset: Address;
  amount: bigint;
  transactionHash: Hex;
  requestHash: Hex;
  httpStatus: number;
  failureReason: NonDeliveryFailureReason;
  observedAt: bigint;
  nonce: Hex;
}

export interface NonDeliveryProofJson {
  agentId: string;
  payer: Address;
  seller: Address;
  resource: string;
  paymentNetwork: string;
  asset: Address;
  amount: string;
  transactionHash: Hex;
  requestHash: Hex;
  httpStatus: number;
  failureReason: NonDeliveryFailureReason;
  observedAt: string;
  nonce: Hex;
}

export type NonDeliveryProofInput = Record<string, unknown> | NonDeliveryProof | NonDeliveryProofJson;

export interface SignedNonDeliveryProof {
  proof: NonDeliveryProofJson;
  signature: Hex;
  digest: Hex;
}

export interface VerifyNonDeliveryProofOptions {
  /** A Base viem PublicClient. Required to verify ERC-1271 and ERC-6492 smart accounts. */
  client?: ReceiptVerificationClient;
}

export interface NonDeliveryProofVerification {
  valid: boolean;
  signer: Address | null;
  reason: string | null;
}

export class NonDeliveryProofError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "NonDeliveryProofError";
    this.code = code;
  }
}

function readField(record: Record<string, unknown>, camel: string, snake: string): unknown {
  return record[camel] !== undefined ? record[camel] : record[snake];
}

function parseUint(value: unknown, bits: number, field: string): bigint {
  let parsed: bigint;
  if (typeof value === "bigint") parsed = value;
  else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new NonDeliveryProofError("bad_non_delivery_proof", `Proof ${field} must be an integer.`);
    }
    parsed = BigInt(value);
  } else if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    parsed = BigInt(value.trim());
  } else {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      `Proof ${field} must be an unsigned integer.`
    );
  }
  const max = (1n << BigInt(bits)) - 1n;
  if (parsed < 0n || parsed > max) {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      `Proof ${field} is outside uint${bits}.`
    );
  }
  return parsed;
}

function parseBytes32(value: unknown, field: string): Hex {
  if (typeof value !== "string") {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      `Proof ${field} must be a bytes32 hex value.`
    );
  }
  const trimmed = value.trim().toLowerCase();
  const normalized = /^[0-9a-f]{64}$/.test(trimmed) ? `0x${trimmed}` : trimmed;
  if (!/^0x[0-9a-f]{64}$/.test(normalized)) {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      `Proof ${field} must be a bytes32 hex value.`
    );
  }
  return normalized as Hex;
}

function parseAddress(value: unknown, field: string): Address {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value.trim())) {
    throw new NonDeliveryProofError("bad_non_delivery_proof", `Proof ${field} must be an address.`);
  }
  try {
    return getAddress(value.trim().toLowerCase() as Address);
  } catch {
    throw new NonDeliveryProofError("bad_non_delivery_proof", `Proof ${field} must be an address.`);
  }
}

function parseStringField(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== "string") {
    throw new NonDeliveryProofError("bad_non_delivery_proof", `Proof ${field} must be a string.`);
  }
  if (!value.trim() || value.length > maxLength || /[\u0000-\u001f]/.test(value)) {
    throw new NonDeliveryProofError("bad_non_delivery_proof", `Proof ${field} is not valid.`);
  }
  return value;
}

function parseFailureReason(value: unknown): NonDeliveryFailureReason {
  if (typeof value !== "string") {
    throw new NonDeliveryProofError("bad_non_delivery_proof", "Proof failureReason is required.");
  }
  const normalized = value.trim().toLowerCase();
  if (!(NON_DELIVERY_FAILURE_REASONS as readonly string[]).includes(normalized)) {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      "Proof failureReason must be timeout, http_5xx, empty_response, invalid_payload, or connection_refused."
    );
  }
  return normalized as NonDeliveryFailureReason;
}

/** Normalize and validate a non-delivery proof from JSON or typed input. */
export function parseNonDeliveryProof(raw: NonDeliveryProofInput): NonDeliveryProof {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new NonDeliveryProofError("bad_non_delivery_proof", "A proof object is required.");
  }
  const record = raw as Record<string, unknown>;
  const paymentNetwork = parseStringField(
    readField(record, "paymentNetwork", "payment_network"),
    "paymentNetwork",
    64
  );
  if (paymentNetwork !== "eip155:8453") {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      "Proof paymentNetwork must be eip155:8453."
    );
  }
  return {
    agentId: parseUint(readField(record, "agentId", "agent_id"), 256, "agentId"),
    payer: parseAddress(record.payer, "payer"),
    seller: parseAddress(record.seller, "seller"),
    resource: parseStringField(record.resource, "resource", 2048),
    paymentNetwork,
    asset: parseAddress(record.asset, "asset"),
    amount: parseUint(record.amount, 256, "amount"),
    transactionHash: parseBytes32(
      readField(record, "transactionHash", "transaction_hash"),
      "transactionHash"
    ),
    requestHash: parseBytes32(readField(record, "requestHash", "request_hash"), "requestHash"),
    httpStatus: Number(parseUint(readField(record, "httpStatus", "http_status"), 16, "httpStatus")),
    failureReason: parseFailureReason(readField(record, "failureReason", "failure_reason")),
    observedAt: parseUint(readField(record, "observedAt", "observed_at"), 64, "observedAt"),
    nonce: parseBytes32(record.nonce, "nonce"),
  };
}

/** JSON-compatible proof with checksum addresses and decimal strings. */
export function serializeNonDeliveryProof(proof: NonDeliveryProof): NonDeliveryProofJson {
  return {
    agentId: proof.agentId.toString(),
    payer: getAddress(proof.payer),
    seller: getAddress(proof.seller),
    resource: proof.resource,
    paymentNetwork: proof.paymentNetwork,
    asset: getAddress(proof.asset),
    amount: proof.amount.toString(),
    transactionHash: proof.transactionHash.toLowerCase() as Hex,
    requestHash: proof.requestHash.toLowerCase() as Hex,
    httpStatus: proof.httpStatus,
    failureReason: proof.failureReason,
    observedAt: proof.observedAt.toString(),
    nonce: proof.nonce.toLowerCase() as Hex,
  };
}

export function nonDeliveryProofTypedData(proof: NonDeliveryProof) {
  return {
    domain: { ...NON_DELIVERY_PROOF_DOMAIN },
    types: NON_DELIVERY_PROOF_TYPES,
    primaryType: NON_DELIVERY_PROOF_PRIMARY_TYPE,
    message: {
      agentId: proof.agentId,
      payer: getAddress(proof.payer),
      seller: getAddress(proof.seller),
      resource: proof.resource,
      paymentNetwork: proof.paymentNetwork,
      asset: getAddress(proof.asset),
      amount: proof.amount,
      transactionHash: proof.transactionHash,
      requestHash: proof.requestHash,
      httpStatus: proof.httpStatus,
      failureReason: proof.failureReason,
      observedAt: proof.observedAt,
      nonce: proof.nonce,
    },
  } as const;
}

/** EIP-712 digest of the non-delivery proof. */
export function hashNonDeliveryProof(proof: NonDeliveryProofInput): Hex {
  return hashTypedData(nonDeliveryProofTypedData(parseNonDeliveryProof(proof)) as never);
}

/** Random 32-byte nonce for non-delivery proofs. */
export function createNonDeliveryProofNonce(): Hex {
  const cryptoApi = (
    globalThis as { crypto?: { getRandomValues?: (array: Uint8Array) => Uint8Array } }
  ).crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random source is unavailable for non-delivery nonce generation.");
  }
  const bytes = new Uint8Array(32);
  cryptoApi.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/** Sign a Valid8tionNonDeliveryProof as the payer. */
export async function signNonDeliveryProof(
  proof: NonDeliveryProofInput,
  signer: Valid8Account
): Promise<SignedNonDeliveryProof> {
  const parsed = parseNonDeliveryProof(proof);
  const signerAddress = getAddress(signer.address);
  if (signerAddress !== getAddress(parsed.payer)) {
    throw new NonDeliveryProofError(
      "bad_non_delivery_proof",
      "Signer address must match proof.payer so payerSignature verifies."
    );
  }
  const signature = await signer.signTypedData(nonDeliveryProofTypedData(parsed) as never);
  return {
    proof: serializeNonDeliveryProof(parsed),
    signature,
    digest: hashNonDeliveryProof(parsed),
  };
}

/** Verify a payer signature. EOA by default; ERC-1271/ERC-6492 when `client` is provided. */
export async function verifyNonDeliveryProof(
  proof: NonDeliveryProofInput,
  signature: Hex,
  options: VerifyNonDeliveryProofOptions = {}
): Promise<NonDeliveryProofVerification> {
  let parsed: NonDeliveryProof;
  try {
    parsed = parseNonDeliveryProof(proof);
  } catch {
    return { valid: false, signer: null, reason: "INVALID_NON_DELIVERY_PROOF" };
  }
  const typed = nonDeliveryProofTypedData(parsed);
  const expected = getAddress(parsed.payer);
  if (options.client) {
    try {
      const valid = await options.client.verifyTypedData({
        address: expected,
        ...typed,
        signature,
      } as never);
      return valid
        ? { valid: true, signer: expected, reason: null }
        : { valid: false, signer: null, reason: "SIGNATURE_INVALID" };
    } catch {
      return { valid: false, signer: null, reason: "SIGNATURE_INVALID" };
    }
  }
  try {
    const recovered = getAddress(
      await recoverTypedDataAddress({ ...typed, signature } as never)
    );
    if (recovered === expected) return { valid: true, signer: recovered, reason: null };
  } catch {
    // Fall through to smart-account guidance.
  }
  try {
    const valid = await verifyTypedData({ address: expected, ...typed, signature } as never);
    if (valid) return { valid: true, signer: expected, reason: null };
  } catch {
    // Standalone verification cannot classify an unrecognized signature.
  }
  return { valid: false, signer: null, reason: "SMART_ACCOUNT_REQUIRES_CLIENT" };
}
