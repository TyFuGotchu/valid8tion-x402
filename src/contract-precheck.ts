/**
 * Client helpers for the Base focus-area fields on contract precheck and
 * trade-permit responses. All helpers add types only; unknown fields from the
 * site are preserved.
 */
import { safeFetch } from "./safe-fetch.js";

export interface FeedStaleness {
  feed?: string;
  updatedAt?: number;
  stalenessSeconds?: number;
  stale?: boolean;
  maxStalenessSeconds?: number;
  [key: string]: unknown;
}

export interface HolderEligibility {
  eligible?: boolean;
  reason?: string;
  reasons?: string[];
  policy?: string;
  [key: string]: unknown;
}

export interface B20PolicyControls {
  blocklist?: boolean;
  allowlist?: boolean;
  paused?: boolean;
  [key: string]: unknown;
}

/** Tokenized stocks fields on trade permit and contract precheck results. */
export interface TokenizedStockFocusFields {
  pendingMultiplier?: string | number | null;
  pausedFeatures?: string[] | Record<string, boolean> | null;
  oraclePaused?: boolean | null;
  feedStaleness?: FeedStaleness | number | null;
  offHoursGapBps?: number | null;
  holderEligibility?: {
    holder?: HolderEligibility | null;
    sender?: HolderEligibility | null;
    receiver?: HolderEligibility | null;
    [key: string]: unknown;
  } | null;
}

/** Launchpad B20 token detection fields on contract precheck results. */
export interface LaunchpadB20Fields {
  issuer?: string | null;
  adminRoles?: string[] | Record<string, unknown> | null;
  pausePowers?: string[] | boolean | null;
  blocklistControls?: string[] | boolean | null;
  policyControls?: B20PolicyControls | string[] | null;
  supplyCap?: string | number | null;
  announcement?: string | Record<string, unknown> | null;
}

export interface ContractPrecheckFocusResult
  extends TokenizedStockFocusFields,
    LaunchpadB20Fields {
  [key: string]: unknown;
}

export const CONTRACT_PRECHECK_ROUTE = "/api/x402/precheck/contract" as const;
export const TRADE_PERMITS_ROUTE = "/api/v1/trade-permits" as const;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/** Add typed focus-area fields to a site response without removing any field. */
export function withContractPrecheckFocusFields<T extends Record<string, unknown>>(response: T): T & ContractPrecheckFocusResult {
  return { ...response } as T & ContractPrecheckFocusResult;
}

export function hasTokenizedStockFields(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return [
    "pendingMultiplier",
    "pausedFeatures",
    "oraclePaused",
    "feedStaleness",
    "offHoursGapBps",
    "holderEligibility",
  ].some((key) => value[key] !== undefined);
}

export function hasLaunchpadB20Fields(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return [
    "issuer",
    "adminRoles",
    "pausePowers",
    "blocklistControls",
    "policyControls",
    "supplyCap",
    "announcement",
  ].some((key) => value[key] !== undefined);
}

/** True when holder, sender and receiver are all eligible (or not reported). */
export function holderEligibilityAllows(value: ContractPrecheckFocusResult | Record<string, unknown>): boolean {
  const holder = isRecord(value) ? value.holderEligibility : null;
  if (!isRecord(holder)) return true;
  for (const role of ["holder", "sender", "receiver"] as const) {
    const entry = holder[role];
    if (isRecord(entry) && entry.eligible === false) return false;
  }
  return true;
}

export interface ContractPrecheckRequest {
  network: string;
  contract: string;
  sender?: string;
  receiver?: string;
  holder?: string;
  [key: string]: unknown;
}

/** Call the site contract precheck route with input validation. */
export async function precheckContract(
  request: ContractPrecheckRequest,
  options: { baseUrl?: string; fetchImpl?: typeof fetch; timeoutMs?: number } = {}
): Promise<{ ok: boolean; status: number; result: ContractPrecheckFocusResult | null; error?: string }> {
  if (!isRecord(request) || typeof request.network !== "string" || !/^eip155:(8453|84532)$/.test(request.network)) {
    return { ok: false, status: 0, result: null, error: "network_not_supported" };
  }
  for (const key of ["contract", "sender", "receiver", "holder"] as const) {
    const value = request[key];
    if (value !== undefined && (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value))) {
      return { ok: false, status: 0, result: null, error: `${key}_malformed` };
    }
  }
  if (typeof request.contract !== "string") return { ok: false, status: 0, result: null, error: "contract_malformed" };
  const base = (options.baseUrl ?? "https://valid8tion.xyz").replace(/\/+$/, "");
  try {
    const response = await safeFetch(
      options.fetchImpl ?? fetch,
      `${base}${CONTRACT_PRECHECK_ROUTE}`,
      {
        method: "POST",
        headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify(request),
      },
      options.timeoutMs ?? 10_000,
      true
    );
    const body = await response.json().catch(() => null);
    if (!response.ok || !isRecord(body)) {
      return { ok: false, status: response.status, result: null, error: `precheck_http_${response.status}` };
    }
    return { ok: true, status: response.status, result: withContractPrecheckFocusFields(body as Record<string, unknown>) };
  } catch {
    return { ok: false, status: 0, result: null, error: "precheck_unreachable" };
  }
}
