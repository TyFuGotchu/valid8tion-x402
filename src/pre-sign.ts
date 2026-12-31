/**
 * Local, non-custodial pre-sign guard for decoded x402 402 challenges.
 * It never signs, never settles, and never changes a Valid8 verdict.
 */

export const BASE_CHAIN = "eip155:8453";
export const BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

/** One Base block time in seconds. */
export const BASE_BLOCK_TIME_SECONDS = 2;
/** Default expected settlement latency in seconds: one Base block time. */
export const DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS = BASE_BLOCK_TIME_SECONDS;

export type PreSignDecision = "allow" | "allow_with_approval" | "require_approval" | "deny";

export type PreSignReasonCode =
  | "NETWORK_NOT_ALLOWED"
  | "ASSET_NOT_ALLOWED"
  | "PRICE_ABOVE_CAP"
  | "PAYTO_CHANGED"
  | "PAYTO_MISMATCH"
  | "SNAPSHOT_STALE"
  | "INSUFFICIENT_HISTORY";

export interface PreSignAccept {
  scheme?: string;
  network?: string;
  asset?: string;
  amount?: string | number;
  maxAmountRequired?: string | number;
  payTo?: string;
  recipient?: string;
}

export interface PreSignChallenge {
  accepts?: PreSignAccept[];
  x402Version?: number | string;
}

export interface PreSignPolicy {
  /** Optional maximum atomic USDC amount the buyer accepts. */
  maxAmountAtomic?: string | number;
  /** Optional pinned recipient address. */
  pinnedPayTo?: string;
  /** paymentTermsDrift.status from a Valid8 precheck or routing row. */
  driftStatus?: string | null;
  /** True when the Valid8 snapshot is older than the buyer's freshness policy. */
  snapshotStale?: boolean;
}

export interface PreSignEvaluation {
  decision: PreSignDecision;
  reasonCodes: PreSignReasonCode[];
  matched: PreSignAccept | null;
}

function sameAddress(a: string | null | undefined, b: string | null | undefined): boolean {
  return Boolean(a && b && a.trim().toLowerCase() === b.trim().toLowerCase());
}

function amountOf(accept: PreSignAccept): bigint | null {
  const raw = accept.amount ?? accept.maxAmountRequired;
  if (raw == null) return null;
  try {
    return BigInt(String(raw).trim());
  } catch {
    return null;
  }
}

/**
 * Evaluate one decoded x402 challenge before signing.
 * Returns allow, deny, or require_approval (allow_with_approval when only
 * advisories apply) with stable reason codes.
 */
export function evaluatePreSignChallenge(
  challenge: PreSignChallenge | null | undefined,
  policy: PreSignPolicy = {}
): PreSignEvaluation {
  const accepts = Array.isArray(challenge?.accepts) ? challenge?.accepts ?? [] : [];
  const reasonCodes: PreSignReasonCode[] = [];
  if (accepts.length === 0) {
    return { decision: "deny", reasonCodes: ["NETWORK_NOT_ALLOWED"], matched: null };
  }

  let chosen: PreSignAccept | null = null;
  for (const accept of accepts) {
    if (!accept || typeof accept !== "object") continue;
    if (String(accept.network ?? "") !== BASE_CHAIN) continue;
    if (String(accept.asset ?? "").toLowerCase() !== BASE_USDC) continue;
    chosen = accept;
    break;
  }
  if (!chosen) {
    const hasBaseNetwork = accepts.some((accept) => String(accept?.network ?? "") === BASE_CHAIN);
    if (!hasBaseNetwork) reasonCodes.push("NETWORK_NOT_ALLOWED");
    else reasonCodes.push("ASSET_NOT_ALLOWED");
    return { decision: "deny", reasonCodes, matched: null };
  }

  const payTo = chosen.payTo ?? chosen.recipient ?? null;
  const amount = amountOf(chosen);
  let deny = false;
  let advisory = false;

  if (policy.maxAmountAtomic != null) {
    try {
      const cap = BigInt(String(policy.maxAmountAtomic).trim());
      if (amount == null || amount > cap) {
        reasonCodes.push("PRICE_ABOVE_CAP");
        deny = true;
      }
    } catch {
      // Ignore an unparseable buyer cap.
    }
  }

  if (policy.pinnedPayTo && !sameAddress(payTo, policy.pinnedPayTo)) {
    reasonCodes.push("PAYTO_MISMATCH");
    deny = true;
  }

  const driftStatus = policy.driftStatus ?? null;
  if (driftStatus === "payto_changed") {
    reasonCodes.push("PAYTO_CHANGED");
    deny = true;
  } else if (driftStatus === "insufficient_history" || driftStatus === "unknown") {
    reasonCodes.push("INSUFFICIENT_HISTORY");
    advisory = true;
  }

  if (policy.snapshotStale) {
    reasonCodes.push("SNAPSHOT_STALE");
    advisory = true;
  }

  if (deny) return { decision: "deny", reasonCodes, matched: chosen };
  if (advisory) return { decision: "require_approval", reasonCodes, matched: chosen };
  return { decision: "allow", reasonCodes, matched: chosen };
}

export interface AuthorizationWindowBeforeSigningInput {
  /** Current UNIX time in whole seconds. */
  now: number;
  /** Whole seconds; defaults to one Base block time. Values below the minimum are raised to it. */
  expectedSettlementLatency?: number;
  /** authorization.validBefore in whole UNIX seconds. */
  validBefore: number;
}

export interface BuyerAuthorizationValidBeforeInput {
  /** authorization.validBefore in whole UNIX seconds, or a decimal integer string. */
  validBefore: number | string;
  /** receipt.expiry in whole UNIX seconds, or a decimal integer string. */
  expiry: number | string;
}

export interface BuyerAuthorizationValidBeforeResult {
  decision: "allow" | "refuse";
  allow: boolean;
  reasons: string[];
  validBefore: number | null;
  expiry: number | null;
}

function wholeSeconds(value: unknown): number | null {
  if (typeof value === "number") {
    return wholeNonNegative(value) ? value : null;
  }
  if (typeof value === "string" && /^(0|[1-9]\d{0,15})$/.test(value)) {
    const parsed = Number(value);
    return wholeNonNegative(parsed) ? parsed : null;
  }
  return null;
}

/**
 * Buyer-side pre-sign check: authorization.validBefore must be at or below
 * receipt.expiry. Uses the existing Mode 1 result codes only. Missing or
 * malformed fields return MISSING_FIELD. validBefore > expiry returns
 * AUTHORIZATION_OUTLIVES_RECEIPT. validBefore equal to expiry is allowed.
 */
export function checkBuyerAuthorizationValidBefore(
  input: BuyerAuthorizationValidBeforeInput | null | undefined
): BuyerAuthorizationValidBeforeResult {
  try {
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return { decision: "refuse", allow: false, reasons: ["MISSING_FIELD"], validBefore: null, expiry: null };
    }
    const validBefore = wholeSeconds((input as BuyerAuthorizationValidBeforeInput).validBefore);
    const expiry = wholeSeconds((input as BuyerAuthorizationValidBeforeInput).expiry);
    if (validBefore === null || expiry === null) {
      return { decision: "refuse", allow: false, reasons: ["MISSING_FIELD"], validBefore, expiry };
    }
    if (validBefore > expiry) {
      return { decision: "refuse", allow: false, reasons: ["AUTHORIZATION_OUTLIVES_RECEIPT"], validBefore, expiry };
    }
    return { decision: "allow", allow: true, reasons: [], validBefore, expiry };
  } catch {
    return { decision: "refuse", allow: false, reasons: ["MISSING_FIELD"], validBefore: null, expiry: null };
  }
}

function wholeNonNegative(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= Number.MAX_SAFE_INTEGER
  );
}

/**
 * Client-side pre-signing window rule: requires now + expectedSettlementLatency < validBefore.
 * Missing, malformed, negative, fractional or non-finite inputs return false. A latency below
 * the minimum (one Base block time, 2 seconds) is raised to the minimum.
 */
export function checkAuthorizationWindowBeforeSigning(
  input: AuthorizationWindowBeforeSigningInput | null | undefined
): boolean {
  try {
    if (!input || typeof input !== "object" || Array.isArray(input)) return false;
    const now = input.now;
    const validBefore = input.validBefore;
    if (!wholeNonNegative(now) || !wholeNonNegative(validBefore)) return false;
    const rawLatency = input.expectedSettlementLatency;
    let latency: number;
    if (rawLatency === undefined) {
      latency = DEFAULT_EXPECTED_SETTLEMENT_LATENCY_SECONDS;
    } else {
      if (!wholeNonNegative(rawLatency)) return false;
      latency = Math.max(rawLatency, BASE_BLOCK_TIME_SECONDS);
    }
    return now + latency < validBefore;
  } catch {
    return false;
  }
}
