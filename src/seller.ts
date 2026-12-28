import { getAddress, type Address, type Hex } from "viem";
import {
  RECEIPT_DEFAULT_VALIDITY_SECONDS,
  VALID8_RECEIPT_HEADER,
  createReceiptNonce,
  deliveryReceiptTypedData,
  encodeReceiptEnvelope,
  hashBody,
  parseDeliveryReceiptV2,
  serializeDeliveryReceipt,
  type DeliveryReceiptV2,
  type DeliveryReceiptV2Json,
  type ReceiptOutcome,
  type Valid8Account,
} from "./receipt.js";

export interface SignValid8ReceiptInput {
  sellerAccount: Valid8Account;
  agentId: bigint | number | string;
  /** Payer address. `buyer` is accepted as a legacy alias. */
  payer?: Address | string;
  buyer?: Address | string;
  /** Seller address. Defaults to sellerAccount.address. */
  seller?: Address | string;
  sellerPayTo?: Address | string;
  /** Exact paid resource identifier. */
  resource: string;
  /** Payment network. Defaults to eip155:8453. */
  paymentNetwork?: string;
  network?: string;
  asset: Address | string;
  amount: bigint | number | string;
  /** Base settlement transaction hash. `settlementTx` is accepted as a legacy alias. */
  transactionHash?: Hex | string;
  settlementTx?: Hex | string;
  requestBody?: unknown;
  responseBody?: unknown;
  requestHash?: Hex | string;
  responseHash?: Hex | string;
  outcome?: ReceiptOutcome | string;
  issuedAt?: bigint | number | string;
  expiresAt?: bigint | number | string;
  nonce?: Hex | string;
}

export interface SignValid8ReceiptResult {
  receipt: DeliveryReceiptV2;
  sellerSig: Hex;
  headerName: typeof VALID8_RECEIPT_HEADER;
  headerValue: string;
  receiptJson: DeliveryReceiptV2Json;
  requestHash: Hex;
  responseHash: Hex;
}

/** Hash request/response bodies, sign the shared v2 EIP-712 receipt, and return a response header. */
export async function signValid8Receipt(
  input: SignValid8ReceiptInput
): Promise<SignValid8ReceiptResult> {
  const seller = getAddress(
    (input.seller ?? input.sellerPayTo ?? input.sellerAccount.address).toString().trim().toLowerCase()
  );
  if (seller !== getAddress(input.sellerAccount.address)) {
    throw new Error("seller must match sellerAccount.address so sellerSig verifies.");
  }
  const payerRaw = input.payer ?? input.buyer;
  if (!payerRaw) {
    throw new Error("signValid8Receipt requires payer (or buyer).");
  }
  const transactionHash = input.transactionHash ?? input.settlementTx;
  if (!transactionHash) {
    throw new Error("signValid8Receipt requires transactionHash (or settlementTx).");
  }
  const requestHash = (input.requestHash ?? hashBody(input.requestBody ?? "")) as Hex;
  const responseHash = (input.responseHash ?? hashBody(input.responseBody ?? "")) as Hex;
  const issuedAt =
    input.issuedAt !== undefined
      ? BigInt(input.issuedAt)
      : BigInt(Math.floor(Date.now() / 1000));
  const expiresAt =
    input.expiresAt !== undefined
      ? BigInt(input.expiresAt)
      : issuedAt + BigInt(RECEIPT_DEFAULT_VALIDITY_SECONDS);
  const receipt = parseDeliveryReceiptV2({
    agentId: input.agentId,
    payer: payerRaw,
    seller,
    resource: input.resource,
    paymentNetwork: input.paymentNetwork ?? input.network ?? "eip155:8453",
    asset: input.asset,
    amount: input.amount,
    transactionHash,
    requestHash,
    responseHash,
    outcome: input.outcome ?? "delivered",
    issuedAt,
    expiresAt,
    nonce: input.nonce ?? createReceiptNonce(),
  });
  const sellerSig = await input.sellerAccount.signTypedData(
    deliveryReceiptTypedData(receipt) as never
  );
  return {
    receipt,
    sellerSig,
    headerName: VALID8_RECEIPT_HEADER,
    headerValue: encodeReceiptEnvelope(receipt, sellerSig),
    receiptJson: serializeDeliveryReceipt(receipt) as DeliveryReceiptV2Json,
    requestHash,
    responseHash,
  };
}
