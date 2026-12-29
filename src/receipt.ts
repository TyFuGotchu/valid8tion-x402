import {
  bytesToHex,
  getAddress,
  hashTypedData,
  keccak256,
  recoverTypedDataAddress,
  toBytes,
  verifyTypedData,
  type Address,
  type Hex,
} from "viem";

/** Canonical v2 EIP-712 domain. No verifyingContract is set in v2. */
export const RECEIPT_V2_DOMAIN = {
  name: "Valid8tionReceipt",
  version: "2",
  chainId: 8453,
} as const;

export const RECEIPT_V2_PRIMARY_TYPE = "Valid8tionDeliveryReceipt" as const;

export const RECEIPT_V2_TYPES = {
  Valid8tionDeliveryReceipt: [
    { name: "agentId", type: "uint256" },
    { name: "payer", type: "address" },
    { name: "seller", type: "address" },
    { name: "resource", type: "string" },
    { name: "paymentNetwork", type: "string" },
    { name: "asset", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "transactionHash", type: "bytes32" },
    { name: "requestHash", type: "bytes32" },
    { name: "responseHash", type: "bytes32" },
    { name: "outcome", type: "string" },
    { name: "issuedAt", type: "uint64" },
    { name: "expiresAt", type: "uint64" },
    { name: "nonce", type: "bytes32" },
  ],
} as const;

/** Compatibility aliases. v2 is the default for building, signing, and hashing. */
export const DELIVERY_RECEIPT_DOMAIN = RECEIPT_V2_DOMAIN;
export const DELIVERY_RECEIPT_PRIMARY_TYPE = RECEIPT_V2_PRIMARY_TYPE;
export const DELIVERY_RECEIPT_TYPES = RECEIPT_V2_TYPES;

/** Time window rules for v2 receipts. */
export const RECEIPT_MAX_FUTURE_SKEW_SECONDS = 60;
export const RECEIPT_MAX_VALIDITY_SECONDS = 24 * 60 * 60;
export const RECEIPT_DEFAULT_VALIDITY_SECONDS = 60 * 60;

/** Legacy v1 constants retained so receipts issued before v0.1.1 still verify. */
export const LEGACY_V1_DELIVERY_RECEIPT_VERIFYING_CONTRACT =
  "0x4200000000000000000000000000000000000021" as const;

export const LEGACY_V1_DELIVERY_RECEIPT_DOMAIN = {
  name: "Valid8tionReceipt",
  version: "1",
  chainId: 8453,
  verifyingContract: LEGACY_V1_DELIVERY_RECEIPT_VERIFYING_CONTRACT,
} as const;

export const LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE = "DeliveryReceipt" as const;

export const LEGACY_V1_DELIVERY_RECEIPT_TYPES = {
  DeliveryReceipt: [
    { name: "agentId", type: "uint256" },
    { name: "network", type: "string" },
    { name: "settlementTx", type: "bytes32" },
    { name: "buyer", type: "address" },
    { name: "sellerPayTo", type: "address" },
    { name: "asset", type: "address" },
    { name: "amount", type: "uint256" },
    { name: "requestHash", type: "bytes32" },
    { name: "responseHash", type: "bytes32" },
    { name: "statusCode", type: "uint16" },
    { name: "settledAt", type: "uint64" },
  ],
} as const;

/** Optional x402 v2 response extension and header names for receipt envelopes. */
export const VALID8_RECEIPT_HEADER = "X-Valid8-Receipt";
export const VALID8_X402_RECEIPT_EXTENSION = "valid8tion-receipt";

export const RECEIPT_OUTCOMES = ["delivered", "failed", "malformed"] as const;
export type ReceiptOutcome = (typeof RECEIPT_OUTCOMES)[number];

export interface DeliveryReceiptV2 {
  agentId: bigint;
  payer: Address;
  seller: Address;
  resource: string;
  paymentNetwork: string;
  asset: Address;
  amount: bigint;
  transactionHash: Hex;
  requestHash: Hex;
  responseHash: Hex;
  outcome: ReceiptOutcome;
  issuedAt: bigint;
  expiresAt: bigint;
  nonce: Hex;
}

export interface LegacyV1DeliveryReceipt {
  agentId: bigint;
  network: string;
  settlementTx: Hex;
  buyer: Address;
  sellerPayTo: Address;
  asset: Address;
  amount: bigint;
  requestHash: Hex;
  responseHash: Hex;
  statusCode: number;
  settledAt: bigint;
}

/** Default receipt type is v2. */
export type DeliveryReceipt = DeliveryReceiptV2;
export type DeliveryReceiptV1 = LegacyV1DeliveryReceipt;
export type AnyDeliveryReceipt = DeliveryReceiptV2 | LegacyV1DeliveryReceipt;

/** JSON-compatible receipt shape. Big integer fields are decimal strings. */
export interface DeliveryReceiptV2Json {
  agentId: string;
  payer: Address;
  seller: Address;
  resource: string;
  paymentNetwork: string;
  asset: Address;
  amount: string;
  transactionHash: Hex;
  requestHash: Hex;
  responseHash: Hex;
  outcome: ReceiptOutcome;
  issuedAt: string;
  expiresAt: string;
  nonce: Hex;
}

export interface LegacyV1DeliveryReceiptJson {
  agentId: string;
  network: string;
  settlementTx: Hex;
  buyer: Address;
  sellerPayTo: Address;
  asset: Address;
  amount: string;
  requestHash: Hex;
  responseHash: Hex;
  statusCode: number;
  settledAt: string;
}

export type DeliveryReceiptJson = DeliveryReceiptV2Json | LegacyV1DeliveryReceiptJson;

/** Minimal account shape needed for EIP-712 signing. Accepts viem privateKeyToAccount accounts. */
export interface Valid8Account {
  address: Address;
  signTypedData: (parameters: never) => Promise<Hex>;
}

/** Minimal viem PublicClient shape used for EOA, ERC-1271, and ERC-6492 verification. */
export interface ReceiptVerificationClient {
  verifyTypedData: (parameters: never) => Promise<boolean>;
}

export interface VerifyReceiptOptions {
  /** A Base viem PublicClient. Required to verify ERC-1271 and ERC-6492 smart accounts. */
  client?: ReceiptVerificationClient;
  /** Unix seconds. Defaults to the current time. */
  now?: number | bigint;
}

export interface SignatureVerificationResult {
  valid: boolean;
  reason: string | null;
}

export interface DeliveryReceiptSignaturesResult {
  buyerValid: boolean;
  sellerValid: boolean;
  valid: boolean;
  buyer: SignatureVerificationResult;
  seller: SignatureVerificationResult;
  reason: string | null;
}

export class DeliveryReceiptError extends Error {
  code: string;
  status: number;

  constructor(code: string, message: string, status = 400) {
    super(message);
    this.name = "DeliveryReceiptError";
    this.code = code;
    this.status = status;
  }
}

function readField(record: Record<string, unknown>, camel: string, snake: string): unknown {
  return record[camel] !== undefined ? record[camel] : record[snake];
}

function parseUint(value: unknown, bits: number, field: string): bigint {
  let parsed: bigint;
  if (typeof value === "bigint") {
    parsed = value;
  } else if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be an integer.`);
    }
    parsed = BigInt(value);
  } else if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    parsed = BigInt(value.trim());
  } else {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be an unsigned integer.`);
  }
  const max = (1n << BigInt(bits)) - 1n;
  if (parsed < 0n || parsed > max) {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} is outside uint${bits}.`);
  }
  return parsed;
}

function parseBytes32(value: unknown, field: string): Hex {
  if (typeof value !== "string") {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be a bytes32 hex value.`);
  }
  const trimmed = value.trim().toLowerCase();
  const normalized = /^[0-9a-f]{64}$/.test(trimmed) ? `0x${trimmed}` : trimmed;
  if (!/^0x[0-9a-f]{64}$/.test(normalized)) {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be a bytes32 hex value.`);
  }
  return normalized as Hex;
}

function parseAddress(value: unknown, field: string): Address {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value.trim())) {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be an address.`);
  }
  try {
    return getAddress(value.trim().toLowerCase() as Address);
  } catch {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be an address.`);
  }
}

function parseStringField(value: unknown, field: string, maxLength: number): string {
  if (typeof value !== "string") {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} must be a string.`);
  }
  if (!value.trim() || value.length > maxLength || /[\u0000-\u001f]/.test(value)) {
    throw new DeliveryReceiptError("bad_receipt", `Receipt ${field} is not valid.`);
  }
  return value;
}

function parseOutcome(value: unknown): ReceiptOutcome {
  if (typeof value !== "string") {
    throw new DeliveryReceiptError("bad_receipt", "Receipt outcome must be delivered, failed, or malformed.");
  }
  const normalized = value.trim().toLowerCase();
  if (!(RECEIPT_OUTCOMES as readonly string[]).includes(normalized)) {
    throw new DeliveryReceiptError("bad_receipt", "Receipt outcome must be delivered, failed, or malformed.");
  }
  return normalized as ReceiptOutcome;
}

export function parseSignature(value: unknown, field = "signature"): Hex {
  if (typeof value !== "string") {
    throw new DeliveryReceiptError("bad_signature", `${field} is required.`);
  }
  const trimmed = value.trim();
  if (!/^0x[0-9a-fA-F]{128,8192}$/.test(trimmed) || (trimmed.length - 2) % 2 !== 0) {
    throw new DeliveryReceiptError("bad_signature", `${field} is not a valid hex signature.`);
  }
  return trimmed as Hex;
}

function asRecord(raw: unknown): Record<string, unknown> {
  let record: Record<string, unknown> | null = null;
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        record = parsed as Record<string, unknown>;
      }
    } catch {
      record = null;
    }
  } else if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    record = raw as Record<string, unknown>;
  }
  if (!record) {
    throw new DeliveryReceiptError("bad_receipt", "A receipt object is required.");
  }
  return record;
}

export function isDeliveryReceiptV2(receipt: AnyDeliveryReceipt): receipt is DeliveryReceiptV2 {
  return (receipt as DeliveryReceiptV2).nonce !== undefined && (receipt as DeliveryReceiptV2).payer !== undefined;
}

function hasV2Shape(record: Record<string, unknown>): boolean {
  if (record.v === 1 || record.version === 1) return false;
  if (record.v === 2 || record.version === 2) return true;
  return (
    record.payer !== undefined ||
    record.paymentNetwork !== undefined ||
    record.payment_network !== undefined ||
    record.transactionHash !== undefined ||
    record.transaction_hash !== undefined ||
    record.issuedAt !== undefined ||
    record.issued_at !== undefined ||
    record.expiresAt !== undefined ||
    record.expires_at !== undefined ||
    record.nonce !== undefined
  );
}

/** Normalize and validate v2 receipt fields from JSON or typed input. */
export function parseDeliveryReceiptV2(raw: unknown): DeliveryReceiptV2 {
  const record = asRecord(raw);
  const paymentNetwork = parseStringField(
    readField(record, "paymentNetwork", "payment_network"),
    "paymentNetwork",
    64
  );
  if (paymentNetwork !== "eip155:8453") {
    throw new DeliveryReceiptError("bad_receipt", "Receipt paymentNetwork must be eip155:8453.");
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
    responseHash: parseBytes32(readField(record, "responseHash", "response_hash"), "responseHash"),
    outcome: parseOutcome(record.outcome),
    issuedAt: parseUint(readField(record, "issuedAt", "issued_at"), 64, "issuedAt"),
    expiresAt: parseUint(readField(record, "expiresAt", "expires_at"), 64, "expiresAt"),
    nonce: parseBytes32(record.nonce, "nonce"),
  };
}

/** Normalize and validate legacy v1 receipt fields. Never rewrites stored receipts. */
export function parseLegacyV1DeliveryReceipt(raw: unknown): LegacyV1DeliveryReceipt {
  const record = asRecord(raw);
  const networkRaw = record.network;
  const network = typeof networkRaw === "string" ? networkRaw.trim() : "";
  if (!network || network.length > 64 || /[\u0000-\u001f]/.test(network)) {
    throw new DeliveryReceiptError("bad_receipt", "Receipt network is not valid.");
  }
  return {
    agentId: parseUint(readField(record, "agentId", "agent_id"), 256, "agentId"),
    network,
    settlementTx: parseBytes32(readField(record, "settlementTx", "settlement_tx"), "settlementTx"),
    buyer: parseAddress(record.buyer, "buyer"),
    sellerPayTo: parseAddress(readField(record, "sellerPayTo", "seller_pay_to"), "sellerPayTo"),
    asset: parseAddress(record.asset, "asset"),
    amount: parseUint(record.amount, 256, "amount"),
    requestHash: parseBytes32(readField(record, "requestHash", "request_hash"), "requestHash"),
    responseHash: parseBytes32(readField(record, "responseHash", "response_hash"), "responseHash"),
    statusCode: Number(parseUint(readField(record, "statusCode", "status_code"), 16, "statusCode")),
    settledAt: parseUint(readField(record, "settledAt", "settled_at"), 64, "settledAt"),
  };
}

/** Normalize and validate receipt fields from JSON or typed input. Detects v1 vs v2. */
export function parseDeliveryReceipt(raw: unknown): AnyDeliveryReceipt {
  const record = asRecord(raw);
  return hasV2Shape(record) ? parseDeliveryReceiptV2(record) : parseLegacyV1DeliveryReceipt(record);
}

/** JSON-compatible receipt with canonical checksum addresses and decimal strings. */
export function serializeDeliveryReceipt(receipt: AnyDeliveryReceipt): DeliveryReceiptJson {
  if (isDeliveryReceiptV2(receipt)) {
    return {
      agentId: receipt.agentId.toString(),
      payer: getAddress(receipt.payer),
      seller: getAddress(receipt.seller),
      resource: receipt.resource,
      paymentNetwork: receipt.paymentNetwork,
      asset: getAddress(receipt.asset),
      amount: receipt.amount.toString(),
      transactionHash: receipt.transactionHash.toLowerCase() as Hex,
      requestHash: receipt.requestHash.toLowerCase() as Hex,
      responseHash: receipt.responseHash.toLowerCase() as Hex,
      outcome: receipt.outcome,
      issuedAt: receipt.issuedAt.toString(),
      expiresAt: receipt.expiresAt.toString(),
      nonce: receipt.nonce.toLowerCase() as Hex,
    };
  }
  return {
    agentId: receipt.agentId.toString(),
    network: receipt.network,
    settlementTx: receipt.settlementTx.toLowerCase() as Hex,
    buyer: getAddress(receipt.buyer),
    sellerPayTo: getAddress(receipt.sellerPayTo),
    asset: getAddress(receipt.asset),
    amount: receipt.amount.toString(),
    requestHash: receipt.requestHash.toLowerCase() as Hex,
    responseHash: receipt.responseHash.toLowerCase() as Hex,
    statusCode: receipt.statusCode,
    settledAt: receipt.settledAt.toString(),
  };
}

export function receiptPayer(receipt: AnyDeliveryReceipt): Address {
  return getAddress(isDeliveryReceiptV2(receipt) ? receipt.payer : receipt.buyer);
}

export function receiptSeller(receipt: AnyDeliveryReceipt): Address {
  return getAddress(isDeliveryReceiptV2(receipt) ? receipt.seller : receipt.sellerPayTo);
}

export function receiptTransactionHash(receipt: AnyDeliveryReceipt): Hex {
  return isDeliveryReceiptV2(receipt) ? receipt.transactionHash : receipt.settlementTx;
}

export function receiptPaymentNetwork(receipt: AnyDeliveryReceipt): string {
  return isDeliveryReceiptV2(receipt) ? receipt.paymentNetwork : receipt.network;
}

export function receiptIssuedAt(receipt: AnyDeliveryReceipt): bigint {
  return isDeliveryReceiptV2(receipt) ? receipt.issuedAt : receipt.settledAt;
}

export function receiptStatusCode(receipt: AnyDeliveryReceipt): number {
  return isDeliveryReceiptV2(receipt) ? 0 : receipt.statusCode;
}

export function deliveryReceiptTypedData(receipt: AnyDeliveryReceipt) {
  if (isDeliveryReceiptV2(receipt)) {
    return {
      domain: { ...RECEIPT_V2_DOMAIN },
      types: RECEIPT_V2_TYPES,
      primaryType: RECEIPT_V2_PRIMARY_TYPE,
      message: {
        agentId: receipt.agentId,
        payer: getAddress(receipt.payer),
        seller: getAddress(receipt.seller),
        resource: receipt.resource,
        paymentNetwork: receipt.paymentNetwork,
        asset: getAddress(receipt.asset),
        amount: receipt.amount,
        transactionHash: receipt.transactionHash,
        requestHash: receipt.requestHash,
        responseHash: receipt.responseHash,
        outcome: receipt.outcome,
        issuedAt: receipt.issuedAt,
        expiresAt: receipt.expiresAt,
        nonce: receipt.nonce,
      },
    } as const;
  }
  return {
    domain: { ...LEGACY_V1_DELIVERY_RECEIPT_DOMAIN },
    types: LEGACY_V1_DELIVERY_RECEIPT_TYPES,
    primaryType: LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE,
    message: {
      agentId: receipt.agentId,
      network: receipt.network,
      settlementTx: receipt.settlementTx,
      buyer: getAddress(receipt.buyer),
      sellerPayTo: getAddress(receipt.sellerPayTo),
      asset: getAddress(receipt.asset),
      amount: receipt.amount,
      requestHash: receipt.requestHash,
      responseHash: receipt.responseHash,
      statusCode: receipt.statusCode,
      settledAt: receipt.settledAt,
    },
  } as const;
}

/** Explicit v2 typed data helper for callers that only handle v2. */
export function deliveryReceiptV2TypedData(receipt: DeliveryReceiptV2) {
  return deliveryReceiptTypedData(receipt);
}

/** Explicit legacy v1 typed data helper. */
export function legacyV1DeliveryReceiptTypedData(receipt: LegacyV1DeliveryReceipt) {
  return {
    domain: { ...LEGACY_V1_DELIVERY_RECEIPT_DOMAIN },
    types: LEGACY_V1_DELIVERY_RECEIPT_TYPES,
    primaryType: LEGACY_V1_DELIVERY_RECEIPT_PRIMARY_TYPE,
    message: {
      agentId: receipt.agentId,
      network: receipt.network,
      settlementTx: receipt.settlementTx,
      buyer: getAddress(receipt.buyer),
      sellerPayTo: getAddress(receipt.sellerPayTo),
      asset: getAddress(receipt.asset),
      amount: receipt.amount,
      requestHash: receipt.requestHash,
      responseHash: receipt.responseHash,
      statusCode: receipt.statusCode,
      settledAt: receipt.settledAt,
    },
  } as const;
}

/** EIP-712 digest used as the unique receipt_digest and EAS receiptDigest. */
export function hashDeliveryReceipt(receipt: AnyDeliveryReceipt): Hex {
  return hashTypedData(deliveryReceiptTypedData(receipt) as never);
}

/** Alias with an explicit digest name for API callers. */
export const computeDeliveryReceiptDigest = hashDeliveryReceipt;

/** Random 32-byte nonce for v2 receipts. */
export function createReceiptNonce(): Hex {
  const cryptoApi = (globalThis as { crypto?: { getRandomValues?: (array: Uint8Array) => Uint8Array } })
    .crypto;
  if (!cryptoApi?.getRandomValues) {
    throw new Error("Secure random source is unavailable for receipt nonce generation.");
  }
  const bytes = new Uint8Array(32);
  cryptoApi.getRandomValues(bytes);
  return bytesToHex(bytes);
}

export type ReceiptTimeWindowReason =
  | "RECEIPT_EXPIRED"
  | "RECEIPT_ISSUED_IN_FUTURE"
  | "RECEIPT_INVALID_WINDOW"
  | "RECEIPT_WINDOW_TOO_LONG";

/** Check the v2 acceptance window. Legacy v1 receipts have no window and always pass. */
export function validateReceiptTimeWindow(
  receipt: AnyDeliveryReceipt,
  now: number | bigint = BigInt(Math.floor(Date.now() / 1000))
): { valid: boolean; reason: ReceiptTimeWindowReason | null } {
  if (!isDeliveryReceiptV2(receipt)) return { valid: true, reason: null };
  const nowSeconds = typeof now === "bigint" ? now : BigInt(Math.trunc(now));
  if (receipt.issuedAt > nowSeconds + BigInt(RECEIPT_MAX_FUTURE_SKEW_SECONDS)) {
    return { valid: false, reason: "RECEIPT_ISSUED_IN_FUTURE" };
  }
  if (receipt.expiresAt <= nowSeconds) {
    return { valid: false, reason: "RECEIPT_EXPIRED" };
  }
  if (receipt.expiresAt <= receipt.issuedAt) {
    return { valid: false, reason: "RECEIPT_INVALID_WINDOW" };
  }
  if (receipt.expiresAt - receipt.issuedAt > BigInt(RECEIPT_MAX_VALIDITY_SECONDS)) {
    return { valid: false, reason: "RECEIPT_WINDOW_TOO_LONG" };
  }
  return { valid: true, reason: null };
}

async function verifyAgainst(
  receipt: AnyDeliveryReceipt,
  signature: Hex,
  expected: Address,
  options: VerifyReceiptOptions = {}
): Promise<SignatureVerificationResult> {
  const windowCheck = validateReceiptTimeWindow(receipt, options.now ?? Math.floor(Date.now() / 1000));
  if (!windowCheck.valid) return { valid: false, reason: windowCheck.reason };
  try {
    const typed = deliveryReceiptTypedData(receipt);
    const address = getAddress(expected);
    if (options.client) {
      const valid = await options.client.verifyTypedData({
        address,
        ...typed,
        signature,
      } as never);
      return valid ? { valid: true, reason: null } : { valid: false, reason: "SIGNATURE_INVALID" };
    }
    const valid = await verifyTypedData({
      address,
      ...typed,
      signature,
    } as never);
    if (valid) return { valid: true, reason: null };
    // Standalone EIP-712 recovery is EOA-only. Without a PublicClient we cannot know
    // whether the expected address is a deployed ERC-1271 account or a counterfactual ERC-6492 account.
    return { valid: false, reason: "SMART_ACCOUNT_REQUIRES_CLIENT" };
  } catch {
    return {
      valid: false,
      reason: options.client ? "SIGNATURE_INVALID" : "SMART_ACCOUNT_REQUIRES_CLIENT",
    };
  }
}

export async function verifyBuyerSignature(
  receipt: AnyDeliveryReceipt,
  signature: Hex,
  options: VerifyReceiptOptions = {}
): Promise<SignatureVerificationResult> {
  return verifyAgainst(receipt, signature, receiptPayer(receipt), options);
}

export async function verifySellerSignature(
  receipt: AnyDeliveryReceipt,
  signature: Hex,
  options: VerifyReceiptOptions = {}
): Promise<SignatureVerificationResult> {
  return verifyAgainst(receipt, signature, receiptSeller(receipt), options);
}

export async function verifyDeliveryReceiptSignatures(
  receipt: AnyDeliveryReceipt,
  buyerSig: Hex,
  sellerSig: Hex,
  options: VerifyReceiptOptions = {}
): Promise<DeliveryReceiptSignaturesResult> {
  const [buyer, seller] = await Promise.all([
    verifyBuyerSignature(receipt, buyerSig, options),
    verifySellerSignature(receipt, sellerSig, options),
  ]);
  const reason = !buyer.valid ? buyer.reason : !seller.valid ? seller.reason : null;
  return {
    buyerValid: buyer.valid,
    sellerValid: seller.valid,
    valid: buyer.valid && seller.valid,
    buyer,
    seller,
    reason,
  };
}

/** Boolean-returning compatibility wrappers. */
export async function isBuyerSignatureValid(
  receipt: AnyDeliveryReceipt,
  signature: Hex,
  options: VerifyReceiptOptions = {}
): Promise<boolean> {
  return (await verifyBuyerSignature(receipt, signature, options)).valid;
}

export async function isSellerSignatureValid(
  receipt: AnyDeliveryReceipt,
  signature: Hex,
  options: VerifyReceiptOptions = {}
): Promise<boolean> {
  return (await verifySellerSignature(receipt, signature, options)).valid;
}

export async function isDeliveryReceiptValid(
  receipt: AnyDeliveryReceipt,
  buyerSig: Hex,
  sellerSig: Hex,
  options: VerifyReceiptOptions = {}
): Promise<boolean> {
  return (await verifyDeliveryReceiptSignatures(receipt, buyerSig, sellerSig, options)).valid;
}

/** keccak256 of the exact request/response body bytes. Strings are UTF-8 bytes. */
export function hashBody(body: unknown): Hex {
  if (typeof body === "string") return keccak256(toBytes(body));
  if (body instanceof Uint8Array) return keccak256(body);
  if (body instanceof ArrayBuffer) return keccak256(new Uint8Array(body));
  if (ArrayBuffer.isView(body)) {
    return keccak256(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  if (body === undefined) return keccak256(toBytes(""));
  if (body === null) return keccak256(toBytes("null"));
  return keccak256(toBytes(JSON.stringify(body)));
}

export const hashRequestBody = hashBody;
export const hashResponseBody = hashBody;

/** True when the receipt responseHash matches the exact response body bytes. */
export function receiptMatchesResponseBody(
  receipt: AnyDeliveryReceipt,
  responseBody: unknown
): boolean {
  return hashBody(responseBody).toLowerCase() === receipt.responseHash.toLowerCase();
}

export interface ReceiptEnvelope {
  v?: 2;
  version: 1 | 2 | "1" | "2";
  receipt: DeliveryReceiptJson;
  sellerSig: Hex;
  sellerSignature?: Hex;
  payerSig?: Hex;
  payerSignature?: Hex;
}

/** Canonical wire envelope for X-Valid8-Receipt and extensions["valid8tion-receipt"]. */
export function encodeReceiptEnvelope(
  receipt: AnyDeliveryReceipt,
  sellerSig: Hex,
  payerSignature?: Hex
): string {
  if (isDeliveryReceiptV2(receipt)) {
    const envelope = {
      v: 2,
      version: "2",
      receipt: serializeDeliveryReceipt(receipt),
      ...(payerSignature ? { payerSignature } : {}),
      sellerSignature: sellerSig,
    };
    return JSON.stringify(envelope);
  }
  const legacy = {
    version: 1,
    receipt: serializeDeliveryReceipt(receipt),
    ...(payerSignature ? { payerSignature } : {}),
    sellerSignature: sellerSig,
  };
  return JSON.stringify(legacy);
}

export function decodeBase64Json(raw: string): unknown {
  const normalized = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
}

/** Parse a receipt envelope from JSON, base64 (standard or base64url) JSON, or a plain object. Missing `v` means v1. */
export function parseReceiptEnvelope(
  raw: unknown
): { receipt: AnyDeliveryReceipt; sellerSig: Hex; payerSig?: Hex; v: 1 | 2 } | null {
  let value: unknown = raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    try {
      value = JSON.parse(trimmed) as unknown;
    } catch {
      try {
        value = decodeBase64Json(trimmed);
      } catch {
        return null;
      }
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  const nested =
    record.envelope && typeof record.envelope === "object"
      ? (record.envelope as Record<string, unknown>)
      : record;
  const receiptRaw = nested.receipt ?? nested.payload ?? record.receipt ?? record.payload ?? nested;
  const signatureRaw =
    nested.sellerSignature ??
    nested.sellerSig ??
    nested.seller_sig ??
    nested.signature ??
    record.sellerSignature ??
    record.sellerSig ??
    record.seller_sig ??
    record.signature;
  const payerRaw =
    nested.payerSignature ??
    nested.payerSig ??
    nested.payer_sig ??
    nested.buyerSig ??
    nested.buyer_sig ??
    record.payerSignature ??
    record.payerSig ??
    record.payer_sig ??
    record.buyerSig ??
    record.buyer_sig;
  const rawVersion = nested.v ?? nested.version ?? record.v ?? record.version;
  const version: 1 | 2 = rawVersion === 2 || rawVersion === "2" ? 2 : 1;
  try {
    const receipt =
      version === 2 ? parseDeliveryReceiptV2(receiptRaw) : parseLegacyV1DeliveryReceipt(receiptRaw);
    const sellerSig = parseSignature(signatureRaw, "sellerSignature");
    const payerSig = payerRaw === undefined ? undefined : parseSignature(payerRaw, "payerSignature");
    return payerSig ? { receipt, sellerSig, payerSig, v: version } : { receipt, sellerSig, v: version };
  } catch {
    return null;
  }
}

/** Official x402 Offer & Receipt extension constants. No EIP-712 types are sent on the wire. */
export const OFFICIAL_X402_OFFER_RECEIPT_EXTENSION = "offer-receipt" as const;
export const OFFICIAL_X402_OFFER_DOMAIN = { name: "x402 offer", version: "1", chainId: 1 } as const;
export const OFFICIAL_X402_RECEIPT_DOMAIN = { name: "x402 receipt", version: "1", chainId: 1 } as const;
export const OFFICIAL_X402_OFFER_PRIMARY_TYPE = "Offer" as const;
export const OFFICIAL_X402_RECEIPT_PRIMARY_TYPE = "Receipt" as const;
export const OFFICIAL_X402_OFFER_TYPES = {
  Offer: [
    { name: "version", type: "uint256" },
    { name: "resourceUrl", type: "string" },
    { name: "scheme", type: "string" },
    { name: "network", type: "string" },
    { name: "asset", type: "string" },
    { name: "payTo", type: "string" },
    { name: "amount", type: "string" },
    { name: "validUntil", type: "uint256" },
  ],
} as const;
export const OFFICIAL_X402_RECEIPT_TYPES = {
  Receipt: [
    { name: "version", type: "uint256" },
    { name: "network", type: "string" },
    { name: "resourceUrl", type: "string" },
    { name: "payer", type: "string" },
    { name: "issuedAt", type: "uint256" },
    { name: "transaction", type: "string" },
  ],
} as const;

export interface OfficialX402ReceiptPayload {
  version: number;
  network: string;
  resourceUrl: string;
  payer: string;
  issuedAt: number;
  transaction: string;
}

export interface OfficialX402SignedReceipt {
  format: "eip712";
  payload: OfficialX402ReceiptPayload;
  signature: Hex;
}

export interface OfficialX402ReceiptInput {
  network: string;
  resourceUrl: string;
  payer: string;
  issuedAt?: number | bigint;
  transaction?: string;
}

export interface OfficialX402ReceiptVerification {
  valid: boolean;
  signer: Address | null;
  reason: string | null;
  payload: OfficialX402ReceiptPayload;
}

export interface VerifyOfficialX402ReceiptOptions {
  expectedSigner?: Address;
  client?: ReceiptVerificationClient;
}

function decodeJsonValue(raw: unknown): unknown {
  let value: unknown = raw;
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) return null;
    try {
      value = JSON.parse(trimmed) as unknown;
    } catch {
      try {
        value = decodeBase64Json(trimmed);
      } catch {
        return null;
      }
    }
  }
  return value;
}

function readHeaderValue(headers: Headers | Record<string, string>, name: string): string | null {
  if (headers instanceof Headers) {
    return headers.get(name) ?? headers.get(name.toLowerCase()) ?? headers.get(name.toUpperCase());
  }
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name.toLowerCase()) return value;
  }
  return null;
}

function findOfficialReceipt(value: unknown, depth = 0): OfficialX402SignedReceipt | null {
  if (!value || typeof value !== "object" || depth > 4) return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findOfficialReceipt(item, depth + 1);
      if (found) return found;
    }
    return null;
  }
  const record = value as Record<string, unknown>;
  if (record.format === "eip712" && record.payload && record.signature) {
    return parseOfficialX402Receipt(record);
  }
  const extensions = record.extensions;
  if (extensions && typeof extensions === "object" && !Array.isArray(extensions)) {
    const ext = (extensions as Record<string, unknown>)[OFFICIAL_X402_OFFER_RECEIPT_EXTENSION];
    const found = findOfficialReceipt(ext, depth + 1);
    if (found) return found;
  }
  if (record.info) {
    const found = findOfficialReceipt(record.info, depth + 1);
    if (found) return found;
  }
  if (record.receipt) {
    const found = findOfficialReceipt(record.receipt, depth + 1);
    if (found) return found;
  }
  return null;
}

/** Parse extensions["offer-receipt"].info.receipt from a Response, headers, PAYMENT-RESPONSE header, or object. */
export function parseOfficialX402Receipt(
  responseOrHeaders: Response | Headers | Record<string, string> | unknown
): OfficialX402SignedReceipt | null {
  try {
    let headers: Headers | Record<string, string> | null = null;
    if (typeof Response !== "undefined" && responseOrHeaders instanceof Response) {
      headers = responseOrHeaders.headers;
    } else if (typeof Headers !== "undefined" && responseOrHeaders instanceof Headers) {
      headers = responseOrHeaders;
    } else if (
      responseOrHeaders &&
      typeof responseOrHeaders === "object" &&
      !Array.isArray(responseOrHeaders) &&
      Object.keys(responseOrHeaders as Record<string, unknown>).some((key) => /payment-response/i.test(key))
    ) {
      headers = responseOrHeaders as Record<string, string>;
    }
    if (headers) {
      const rawHeader = readHeaderValue(headers, "PAYMENT-RESPONSE") ?? readHeaderValue(headers, "X-PAYMENT-RESPONSE");
      if (rawHeader) {
        const decoded = decodeBase64Json(rawHeader);
        const found = findOfficialReceipt(decoded);
        if (found) return found;
      }
    }
    const value = decodeJsonValue(responseOrHeaders);
    if (!value) return null;
    return findOfficialReceipt(value);
  } catch {
    return null;
  }
}

function normalizeOfficialReceiptPayload(record: Record<string, unknown>): OfficialX402ReceiptPayload {
  const payloadRaw = record.payload ?? record;
  if (!payloadRaw || typeof payloadRaw !== "object" || Array.isArray(payloadRaw)) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt payload is required.");
  }
  const payload = payloadRaw as Record<string, unknown>;
  const version = Number(payload.version);
  const issuedAt = Number(payload.issuedAt);
  if (!Number.isSafeInteger(version) || version < 1) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt version is invalid.");
  }
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt issuedAt is invalid.");
  }
  if (typeof payload.network !== "string" || !payload.network.trim()) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt network is required.");
  }
  if (typeof payload.resourceUrl !== "string" || !payload.resourceUrl.trim()) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt resourceUrl is required.");
  }
  if (typeof payload.payer !== "string" || !payload.payer.trim()) {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt payer is required.");
  }
  const transaction = payload.transaction == null ? "" : String(payload.transaction);
  return {
    version,
    network: payload.network,
    resourceUrl: payload.resourceUrl,
    payer: payload.payer,
    issuedAt,
    transaction,
  };
}

function parseOfficialX402ReceiptRecord(raw: Record<string, unknown>): OfficialX402SignedReceipt {
  if (raw.format !== "eip712") {
    throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt format must be eip712.");
  }
  const payload = normalizeOfficialReceiptPayload(raw);
  const signature = parseSignature(raw.signature, "signature");
  return { format: "eip712", payload, signature };
}

function officialTypedData(payload: OfficialX402ReceiptPayload) {
  return {
    domain: { ...OFFICIAL_X402_RECEIPT_DOMAIN },
    types: OFFICIAL_X402_RECEIPT_TYPES,
    primaryType: OFFICIAL_X402_RECEIPT_PRIMARY_TYPE,
    message: {
      version: BigInt(payload.version),
      network: payload.network,
      resourceUrl: payload.resourceUrl,
      payer: payload.payer,
      issuedAt: BigInt(payload.issuedAt),
      transaction: payload.transaction,
    },
  } as const;
}

/** Create an official x402 Receipt using the normative EIP-712 domain and Receipt types. */
export async function createOfficialX402Receipt(
  input: OfficialX402ReceiptInput,
  signer: Valid8Account
): Promise<OfficialX402SignedReceipt> {
  if (!input.network || !input.resourceUrl || !input.payer) {
    throw new DeliveryReceiptError(
      "bad_official_receipt",
      "createOfficialX402Receipt requires network, resourceUrl, and payer."
    );
  }
  const issuedAt =
    input.issuedAt === undefined
      ? Math.floor(Date.now() / 1000)
      : Number(input.issuedAt);
  if (!Number.isSafeInteger(issuedAt) || issuedAt < 0) {
    throw new DeliveryReceiptError("bad_official_receipt", "issuedAt must be a Unix timestamp.");
  }
  const payload: OfficialX402ReceiptPayload = {
    version: 1,
    network: input.network,
    resourceUrl: input.resourceUrl,
    payer: input.payer,
    issuedAt,
    transaction: input.transaction ?? "",
  };
  const signature = await signer.signTypedData(officialTypedData(payload) as never);
  return { format: "eip712", payload, signature };
}

/** Verify an official x402 EIP-712 receipt. Supports EOA plus ERC-1271/ERC-6492 through `client`. */
export async function verifyOfficialX402Receipt(
  receipt: OfficialX402SignedReceipt | unknown,
  options: VerifyOfficialX402ReceiptOptions = {}
): Promise<OfficialX402ReceiptVerification> {
  let parsed: OfficialX402SignedReceipt;
  try {
    const record = decodeJsonValue(receipt);
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new DeliveryReceiptError("bad_official_receipt", "Official x402 receipt is required.");
    }
    parsed = parseOfficialX402ReceiptRecord(record as Record<string, unknown>);
  } catch {
    return {
      valid: false,
      signer: null,
      reason: "INVALID_OFFICIAL_RECEIPT",
      payload: {
        version: 0,
        network: "",
        resourceUrl: "",
        payer: "",
        issuedAt: 0,
        transaction: "",
      },
    };
  }
  const expected = options.expectedSigner ? getAddress(options.expectedSigner) : undefined;
  const typed = officialTypedData(parsed.payload);
  try {
    const recovered = getAddress(
      await recoverTypedDataAddress({ ...typed, signature: parsed.signature } as never)
    );
    if (!expected || recovered === expected) {
      return { valid: true, signer: recovered, reason: null, payload: parsed.payload };
    }
  } catch {
    // Fall through to smart-account verification when a client is supplied.
  }
  if (expected && options.client) {
    try {
      const valid = await options.client.verifyTypedData({
        address: expected,
        ...typed,
        signature: parsed.signature,
      } as never);
      if (valid) return { valid: true, signer: expected, reason: null, payload: parsed.payload };
      return { valid: false, signer: null, reason: "SIGNATURE_INVALID", payload: parsed.payload };
    } catch {
      return { valid: false, signer: null, reason: "SIGNATURE_INVALID", payload: parsed.payload };
    }
  }
  return {
    valid: false,
    signer: null,
    reason: expected ? "SMART_ACCOUNT_REQUIRES_CLIENT" : "SIGNATURE_INVALID",
    payload: parsed.payload,
  };
}
