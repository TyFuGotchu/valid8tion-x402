/**
 * Universal CAIP-2 and multi-asset helpers for the 0.6.0 SDK.
 * Mirrors the Phase 1 server validation rules in src/lib/valid8/caip.ts.
 */

export type Caip2Family = "evm" | "solana" | "generic";

export interface Caip2Network {
  network: string;
  namespace: string;
  reference: string;
  family: Caip2Family;
  /** Numeric chain id for eip155 networks, otherwise null. */
  chainId: number | null;
}

export const DEFAULT_CAIP2_NETWORK = "eip155:8453" as const;
export const DEFAULT_CAIP2_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" as const;
export const NATIVE_CAIP2_ASSET = "0x0000000000000000000000000000000000000000" as const;

const EVM_ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const ZERO_ADDRESS = /^0x0{40}$/i;
const BASE58 = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const NAMESPACE = /^[a-z0-9-]{3,8}$/;
const GENERIC_REFERENCE = /^[A-Za-z0-9-]{1,64}$/;
const EVM_CHAIN_ID = /^[1-9][0-9]{0,17}$/;
const GENERIC_PAYTO = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const GENERIC_ASSET = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/;
const SOLANA_REFERENCE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

function decodeBase58(value: string): Buffer | null {
  if (!value || value.length > 88) return null;
  let leadingZeros = 0;
  while (leadingZeros < value.length && value[leadingZeros] === "1") leadingZeros += 1;
  let num = 0n;
  for (const char of value) {
    const index = BASE58_ALPHABET.indexOf(char);
    if (index < 0) return null;
    num = num * 58n + BigInt(index);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  return Buffer.concat([Buffer.alloc(leadingZeros), Buffer.from(bytes)]);
}

function isSolanaPublicKey(value: string): boolean {
  if (!BASE58.test(value)) return false;
  const bytes = decodeBase58(value);
  return bytes !== null && bytes.length === 32;
}

/** Parse and validate a CAIP-2 identifier. Returns null for malformed input. */
export function parseCaip2Network(value: unknown): Caip2Network | null {
  if (typeof value !== "string") return null;
  const text = value;
  if (text !== text.trim()) return null;
  if (text.length < 5 || text.length > 73) return null;
  const parts = text.split(":");
  if (parts.length !== 2) return null;
  const [namespace, reference] = parts;
  if (!NAMESPACE.test(namespace) || !GENERIC_REFERENCE.test(reference)) return null;

  if (namespace === "eip155") {
    if (!EVM_CHAIN_ID.test(reference)) return null;
    const chainId = Number(reference);
    if (!Number.isSafeInteger(chainId) || chainId <= 0) return null;
    return { network: `eip155:${reference}`, namespace, reference, family: "evm", chainId };
  }
  if (namespace === "solana") {
    if (!SOLANA_REFERENCE.test(reference)) return null;
    return { network: `solana:${reference}`, namespace, reference, family: "solana", chainId: null };
  }
  return { network: `${namespace}:${reference}`, namespace, reference, family: "generic", chainId: null };
}

function validatePayTo(network: Caip2Network, value: string): string | null {
  if (typeof value !== "string") return "payTo is required";
  if (!value || value !== value.trim()) return "payTo must not have surrounding whitespace";
  if (network.family === "evm") {
    if (!EVM_ADDRESS.test(value) || ZERO_ADDRESS.test(value)) return "payTo must be a valid EVM address";
    return null;
  }
  if (network.family === "solana") {
    if (!isSolanaPublicKey(value)) return "payTo must be a valid Base58 32-byte Solana public key";
    return null;
  }
  if (!GENERIC_PAYTO.test(value)) return "payTo is not a valid identifier for this network";
  return null;
}

function isEvmCaip19Asset(network: Caip2Network, value: string): boolean | null {
  const match = value.match(/^eip155:([1-9][0-9]{0,17})\/(erc20|slip44):(.+)$/);
  if (!match) return null;
  const [, chain, kind, subject] = match;
  if (Number(chain) !== network.chainId) return false;
  if (kind === "erc20") return EVM_ADDRESS.test(subject) && !ZERO_ADDRESS.test(subject);
  return subject === "60";
}

function isSolanaCaip19Asset(network: Caip2Network, value: string): boolean | null {
  const match = value.match(/^solana:([1-9A-HJ-NP-Za-km-z]+)\/(slip44|token):(.+)$/);
  if (!match) return null;
  const [, reference, kind, subject] = match;
  if (reference !== network.reference) return false;
  if (kind === "slip44") return subject === "501";
  return isSolanaPublicKey(subject);
}

function validateAsset(network: Caip2Network, value: string): string | null {
  if (typeof value !== "string") return "asset is required";
  if (!value || value !== value.trim()) return "asset must not have surrounding whitespace";
  if (value === "native") return null;

  if (network.family === "evm") {
    if (EVM_ADDRESS.test(value)) return null;
    const caip19 = isEvmCaip19Asset(network, value);
    if (caip19 === true) return null;
    if (caip19 === false) return "asset CAIP-19 reference does not match the target network";
    if (/^eip155:/i.test(value)) return "asset is not a valid CAIP-19 ERC-20 or native token for this EVM network";
    return "asset must be a 20-byte EVM address, native sentinel, native, or CAIP-19 eip155 asset";
  }
  if (network.family === "solana") {
    if (isSolanaPublicKey(value)) return null;
    const caip19 = isSolanaCaip19Asset(network, value);
    if (caip19 === true) return null;
    if (caip19 === false) return "asset CAIP-19 reference does not match the target network";
    if (/^solana:/i.test(value)) return "asset is not a valid CAIP-19 Solana token or SOL asset";
    return "asset must be a Base58 32-byte Solana mint, native, or CAIP-19 solana slip44:501 asset";
  }
  if (!GENERIC_ASSET.test(value)) return "asset is not a valid identifier for this network";
  return null;
}

export interface IntentTargetInput {
  network?: string;
  chainId?: number | null;
  payTo: string;
  asset?: string;
}

export interface IntentTargetValidation {
  ok: boolean;
  network: Caip2Network | null;
  payTo: string | null;
  asset: string | null;
  errors: string[];
}

/**
 * Validate the CAIP-2 network, payTo, and optional asset together.
 * Defaults to eip155:8453 and Base USDC when both network and asset are omitted.
 */
export function validateIntentTarget(input: IntentTargetInput): IntentTargetValidation {
  const errors: string[] = [];
  const requestedChainId = input.chainId ?? undefined;
  const networkText =
    input.network ??
    (requestedChainId !== undefined ? `eip155:${requestedChainId}` : DEFAULT_CAIP2_NETWORK);
  const network = parseCaip2Network(networkText);
  if (!network) {
    errors.push("network must be a valid CAIP-2 identifier");
    return { ok: false, network: null, payTo: null, asset: null, errors };
  }
  if (requestedChainId !== undefined) {
    if (network.family !== "evm") {
      errors.push("chainId is only supported for eip155 networks");
    } else if (network.chainId !== requestedChainId) {
      errors.push("chainId must match the eip155 network");
    }
  }
  const payToError = validatePayTo(network, input.payTo);
  if (payToError) errors.push(payToError);

  const asset =
    input.asset ?? (network.network === DEFAULT_CAIP2_NETWORK ? DEFAULT_CAIP2_ASSET : undefined);
  if (!asset) {
    errors.push("asset is required for networks other than eip155:8453");
  } else {
    const assetError = validateAsset(network, asset);
    if (assetError) errors.push(assetError);
  }

  const ok = errors.length === 0;
  return {
    ok,
    network,
    payTo: payToError ? null : input.payTo,
    asset: asset && (ok || !errors.includes("asset is required for networks other than eip155:8453")) ? asset : null,
    errors,
  };
}

/** Extract the ERC-20 contract address from a validated EVM asset, or null for native assets. */
export function evmTokenAddress(asset: string): string | null {
  const text = asset.trim();
  if (text === "native") return null;
  if (EVM_ADDRESS.test(text)) return ZERO_ADDRESS.test(text) ? null : text;
  const match = text.match(/^eip155:[1-9][0-9]{0,17}\/erc20:(0x[0-9a-fA-F]{40})$/);
  if (match && !ZERO_ADDRESS.test(match[1])) return match[1];
  return null;
}
