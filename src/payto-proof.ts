import {
  verifyReceiptFirstV2,
  type ReceiptFirstV2VerificationInput,
  type ReceiptFirstV2VerificationResult,
} from "./receipt-first-v2.js";
import { safeFetch } from "./safe-fetch.js";

const DEFAULT_TIMEOUT_MS = 3_000;

export const PAYTO_DNS_PREFIX = "_x402-payto" as const;
export const PAYTO_DNS_VERSION = "x402payto1" as const;
export const PAYTO_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query" as const;

export interface PayToRecordParse {
  ok: boolean;
  outcome: "verified" | "absent" | "mismatch" | "malformed";
  addresses: string[];
  record: string | null;
  source?: "a" | "payto" | "both" | null;
  reason?: string;
}

function normalizePayToDnsAddress(value: string): string | null {
  const trimmed = value.trim();
  return /^0x[0-9a-fA-F]{40}$/.test(trimmed) ? trimmed.toLowerCase() : null;
}

/**
 * Parse one _x402-payto TXT record for v=x402payto1.
 * Accepts a= and payto=. Repeated keys are malformed. If both are present and
 * equal they are accepted; if both are present and differ the record is malformed.
 */
export function parseX402PayToTxtRecord(input: string): PayToRecordParse {
  if (typeof input !== "string") return { ok: false, outcome: "malformed", addresses: [], record: null, reason: "empty_record" };
  const record = input.trim().replace(/\s+/g, " ");
  if (!record) return { ok: false, outcome: "malformed", addresses: [], record: input, reason: "empty_record" };
  if (record.length > 1024) return { ok: false, outcome: "malformed", addresses: [], record: record.slice(0, 200), reason: "record_too_long" };
  const parts = record.split(";").map((part) => part.trim()).filter(Boolean);
  const seen = new Map<string, string[]>();
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq <= 0) return { ok: false, outcome: "malformed", addresses: [], record, reason: "bad_pair" };
    const key = part.slice(0, eq).trim().toLowerCase();
    const value = part.slice(eq + 1).trim();
    if (!/^[a-z0-9-]+$/.test(key) || !value) {
      return { ok: false, outcome: "malformed", addresses: [], record, reason: "bad_pair" };
    }
    const list = seen.get(key) ?? [];
    list.push(value);
    seen.set(key, list);
  }
  const version = seen.get("v");
  if (!version || version.length !== 1 || version[0].toLowerCase() !== PAYTO_DNS_VERSION) {
    return { ok: false, outcome: "malformed", addresses: [], record, reason: "unsupported_version" };
  }
  for (const [key, values] of seen.entries()) {
    if (values.length > 1) return { ok: false, outcome: "malformed", addresses: [], record, reason: `repeated_key_${key}` };
  }
  const a = seen.get("a")?.[0];
  const payto = seen.get("payto")?.[0];
  if (!a && !payto) return { ok: false, outcome: "malformed", addresses: [], record, reason: "missing_address" };
  const addresses: string[] = [];
  let source: "a" | "payto" | "both" = "a";
  if (a) {
    const normalized = normalizePayToDnsAddress(a);
    if (!normalized) return { ok: false, outcome: "malformed", addresses: [], record, reason: "bad_a_address" };
    addresses.push(normalized);
  }
  if (payto) {
    const normalized = normalizePayToDnsAddress(payto);
    if (!normalized) return { ok: false, outcome: "malformed", addresses: [], record, reason: "bad_payto_address" };
    if (a) {
      if (normalizePayToDnsAddress(a) !== normalized) {
        return { ok: false, outcome: "malformed", addresses: [], record, reason: "a_payto_mismatch" };
      }
      source = "both";
    } else {
      addresses.push(normalized);
      source = "payto";
    }
  }
  return { ok: true, outcome: "verified", addresses, record, source };
}

export function evaluatePayToRecords(address: string, records: string[]): PayToRecordParse {
  const target = normalizePayToDnsAddress(address);
  if (!target) return { ok: false, outcome: "malformed", addresses: [], record: "", reason: "bad_target_address" };
  if (!Array.isArray(records) || records.length === 0) return { ok: true, outcome: "absent", addresses: [], record: null, source: null };
  const parsed: PayToRecordParse[] = [];
  for (const record of records) {
    const one = parseX402PayToTxtRecord(record);
    if (!one.ok) return one;
    parsed.push(one);
  }
  const addresses = [...new Set(parsed.flatMap((entry) => entry.addresses))];
  const matching = parsed.find((entry) => entry.addresses.includes(target));
  if (matching) {
    return { ok: true, outcome: "verified", addresses, record: matching.record ?? "", source: matching.source ?? "a" };
  }
  const first = parsed[0];
  return { ok: true, outcome: "mismatch", addresses, record: first.record ?? "", source: first.source ?? "a" };
}

export function isValidDnsDomain(input: string): boolean {
  if (typeof input !== "string") return false;
  const domain = input.trim().toLowerCase().replace(/\.$/, "");
  if (!domain || domain.length > 253) return false;
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain)) return false;
  return !domain.split(".").some((label) => label.length === 0);
}

/**
 * Rewrite one TXT record so x402-trust-guard's a=-only parser reads payto= the
 * Valid8 way: payto= alone becomes a=, both equal collapse to a=, both different
 * become a repeated a= key (which the dependency reports as malformed).
 */
export function normalizePayToRecordForDependency(input: string): string {
  if (typeof input !== "string") return input;
  const parts = input.split(";").map((part) => part.trim()).filter(Boolean);
  const hasPayto = parts.some((part) => {
    const eq = part.indexOf("=");
    return eq > 0 && part.slice(0, eq).trim().toLowerCase() === "payto";
  });
  if (!hasPayto) return input;
  const aValue = parts
    .map((part) => {
      const eq = part.indexOf("=");
      return eq > 0 ? { key: part.slice(0, eq).trim().toLowerCase(), value: part.slice(eq + 1).trim() } : null;
    })
    .find((entry) => entry?.key === "a")?.value;
  const out: string[] = [];
  for (const part of parts) {
    const eq = part.indexOf("=");
    const key = eq > 0 ? part.slice(0, eq).trim().toLowerCase() : "";
    if (key !== "payto") {
      out.push(part);
      continue;
    }
    const value = part.slice(eq + 1).trim();
    const normalizedA = aValue ? normalizePayToDnsAddress(aValue) : null;
    const normalizedPayto = normalizePayToDnsAddress(value);
    if (normalizedA && normalizedPayto && normalizedA === normalizedPayto) {
      // Both equal: keep the a= pair only.
      continue;
    }
    out.push(`a=${value}`);
  }
  // If payto= was present but the original had no a=, the rename above produced a=.
  // If both were present and differed, the rename produced two a= keys.
  return out.join("; ");
}

/** Wrap a DoH fetch so TXT answers with payto= are normalized before x402-trust-guard parses them. */
export function wrapPayToDohFetch(fetchImpl: typeof fetch): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    const response = await fetchImpl(input, init);
    let url = "";
    try {
      url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    } catch {
      return response;
    }
    if (!/cloudflare-dns\.com\/dns-query/i.test(url) || !response.ok) return response;
    try {
      const text = await response.clone().text();
      const parsed = JSON.parse(text) as { Answer?: Array<{ type?: number; data?: unknown }> };
      if (!parsed || !Array.isArray(parsed.Answer)) return response;
      let changed = false;
      for (const answer of parsed.Answer) {
        if (answer && answer.type === 16 && typeof answer.data === "string") {
          const raw = answer.data;
          const quoted = raw.startsWith('"');
          const parts = quoted ? [...raw.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, "$1")) : [];
          const joined = parts.length ? parts.join("") : raw;
          const normalized = normalizePayToRecordForDependency(joined);
          if (normalized !== joined) {
            answer.data = quoted ? JSON.stringify(normalized) : normalized;
            changed = true;
          }
        }
      }
      if (!changed) return response;
      return new Response(JSON.stringify(parsed), { status: response.status, statusText: response.statusText, headers: response.headers });
    } catch {
      return response;
    }
  }) as typeof fetch;
}

export interface PayToDnsLookupResult {
  ok: boolean;
  domain: string | null;
  recordName: string | null;
  address: string | null;
  outcome: "verified" | "absent" | "mismatch" | "malformed" | "unchecked";
  record: string | null;
  addresses: string[];
  reason?: string;
  publishRecord?: string | null;
  lookup: "dns_over_https";
}

/** Self-serve payTo DNS checker helper. Set DoH endpoint, bounded timeout, no redirects. */
export async function checkPayToDns(input: {
  domain: string;
  address: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}): Promise<PayToDnsLookupResult> {
  const domain = typeof input?.domain === "string" ? input.domain.trim().toLowerCase().replace(/\.$/, "") : "";
  const address = typeof input?.address === "string" ? normalizePayToDnsAddress(input.address) : null;
  const base = { domain: domain || null, address, lookup: "dns_over_https" as const };
  if (!address) return { ...base, ok: false, recordName: null, outcome: "malformed", record: null, addresses: [], reason: "bad_address" };
  if (!isValidDnsDomain(domain)) {
    return { ...base, ok: false, recordName: null, outcome: "malformed", record: null, addresses: [], reason: "bad_domain" };
  }
  const recordName = `${PAYTO_DNS_PREFIX}.${domain}`;
  const publishRecord = `${recordName} TXT "v=${PAYTO_DNS_VERSION}; a=${address}"`;
  const timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs < 100 || timeoutMs > 30_000) {
    return { ...base, ok: false, recordName, outcome: "unchecked", record: null, addresses: [], reason: "bad_timeout", publishRecord };
  }
  try {
    const url = `${PAYTO_DOH_ENDPOINT}?name=${encodeURIComponent(recordName)}&type=TXT`;
    const response = await safeFetch(
      input.fetchImpl ?? fetch,
      url,
      { method: "GET", headers: { accept: "application/dns-json" } },
      timeoutMs,
      true
    );
    if (response.status === 404) {
      return { ...base, ok: true, recordName, outcome: "absent", record: null, addresses: [], publishRecord };
    }
    if (response.status < 200 || response.status >= 300) {
      return { ...base, ok: false, recordName, outcome: "unchecked", record: null, addresses: [], reason: `doh_http_${response.status}`, publishRecord };
    }
    const parsed = (await response.json()) as { Answer?: Array<{ type?: number; data?: string }> };
    const records = (parsed.Answer ?? [])
      .filter((answer) => answer.type === 16 && typeof answer.data === "string")
      .map((answer) => String(answer.data).replace(/^"|"$/g, "").replace(/\\"/g, '"'));
    const evaluated = evaluatePayToRecords(address, records);
    if (!evaluated.ok) {
      return { ...base, ok: true, recordName, outcome: "malformed", record: evaluated.record || null, addresses: evaluated.addresses, reason: evaluated.reason, publishRecord };
    }
    return {
      ...base,
      ok: true,
      recordName,
      outcome: evaluated.outcome,
      record: evaluated.record,
      addresses: evaluated.addresses,
      publishRecord: evaluated.outcome === "verified" ? null : publishRecord,
    };
  } catch {
    return { ...base, ok: false, recordName, outcome: "unchecked", record: null, addresses: [], reason: "doh_unreachable", publishRecord };
  }
}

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
  const wrappedFetch = wrapPayToDohFetch(options.fetch ?? fetch);

  let timer: ReturnType<typeof setTimeout> | undefined;
  const lookup: PayToProofDnsLookup | null = await Promise.race([
    checkPayTo(host, String(input.accepted.payTo), {
      ...options,
      fetch: wrappedFetch,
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
