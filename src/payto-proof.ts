import {
  verifyReceiptFirstV2,
  type ReceiptFirstV2VerificationInput,
  type ReceiptFirstV2VerificationResult,
} from "./receipt-first-v2.js";

const DEFAULT_TIMEOUT_MS = 3_000;

// Written out here instead of imported, so the published types don't need the optional x402-trust-guard.
export type PayToProofDnsOutcome = "verified" | "absent" | "mismatch" | "forwarded" | "malformed" | "unchecked";

export interface PayToProofDnsLookup {
  outcome: PayToProofDnsOutcome;
  /** How strongly the address is proven, when verified: `dns` or `dns_signed`. */
  level?: string;
  /** The addresses the seller does list, on a mismatch. */
  proven?: string[];
  dnssec?: "validated" | "insecure" | "unknown";
}

export interface PayToProofDnsOptions {
  fetch?: typeof fetch;
  /** DNS over HTTPS endpoint (JSON API). Default: Cloudflare. */
  doh?: string;
  /** Give up on the lookup after this long and report `unchecked`. Default 3000. */
  timeoutMs?: number;
}

export interface PayToProofDnsCheck {
  /** `payToProof.outcome` from the receipt. */
  reported: string;
  /** What the seller's public DNS says now (x402-foundation/x402#4524). */
  live: PayToProofDnsOutcome;
  /** True when DNS was read and gives the same outcome as the receipt. */
  confirmed: boolean;
  /** The full lookup result, or null when the lookup threw or timed out. */
  lookup: PayToProofDnsLookup | null;
}

export interface ReceiptFirstV2DnsVerificationResult extends ReceiptFirstV2VerificationResult {
  /** Null when the receipt failed offline, so nothing was looked up. */
  payToProofDns: PayToProofDnsCheck | null;
}

/**
 * `verifyReceiptFirstV2`, then a look at the seller's payout proof in public DNS, so the buyer doesn't have to take the
 * issuer's word for `payToProof`. Same input. Nothing is looked up unless the receipt is `BOUND` offline.
 *
 * Turns `BOUND` into `PAYTO_FAILED` when
 * - the seller lists payout addresses in DNS and `accepted.payTo` isn't one of them, or
 * - the receipt says `verified` and DNS doesn't back that up.
 *
 * A lookup that fails or times out is `unchecked`. As in the spec, that doesn't fail the receipt: `confirmed` is false and
 * the caller decides.
 *
 * Needs the optional peer dependency `x402-trust-guard`.
 */
export async function verifyReceiptFirstV2WithDns(
  input: ReceiptFirstV2VerificationInput,
  { timeoutMs = DEFAULT_TIMEOUT_MS, ...options }: PayToProofDnsOptions = {}
): Promise<ReceiptFirstV2DnsVerificationResult> {
  const offline = verifyReceiptFirstV2(input);
  if (!offline.bound) return { ...offline, payToProofDns: null };

  // Throws on a URL that can't be read, which would otherwise look like a seller with no proof.
  const host = new URL(input.requestedUrl).hostname;
  const reported = (input.receipt.payToProof as { outcome: string }).outcome;
  const { checkPayTo } = await loadPayoutProof();

  let timer: ReturnType<typeof setTimeout> | undefined;
  const lookup: PayToProofDnsLookup | null = await Promise.race([
    checkPayTo(host, String(input.accepted.payTo), {
      ...options,
      network: String(input.accepted.network),
      fresh: true,
    }).catch(() => null),
    new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));

  const live = lookup?.outcome ?? "unchecked";
  const payToProofDns = { reported, live, confirmed: live !== "unchecked" && live === reported, lookup };
  const unsupported = reported === "verified" && live !== "verified" && live !== "unchecked";
  if (live === "mismatch" || unsupported) {
    return { ...offline, result: "PAYTO_FAILED", code: "PAYTO_FAILED", ok: false, bound: false, payToProofDns };
  }
  return { ...offline, payToProofDns };
}

interface PayoutProofModule {
  checkPayTo(
    urlOrHost: string,
    payTo: string,
    opts?: { network?: string; fresh?: boolean; fetch?: typeof fetch; doh?: string }
  ): Promise<PayToProofDnsLookup>;
}

async function loadPayoutProof(): Promise<PayoutProofModule> {
  try {
    const specifier = "x402-trust-guard/payout-proof";
    return (await import(specifier)) as PayoutProofModule;
  } catch (cause) {
    throw new Error("verifyReceiptFirstV2WithDns needs x402-trust-guard: npm install x402-trust-guard", { cause });
  }
}
