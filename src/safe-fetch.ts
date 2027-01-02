/**
 * Bounds every outbound call the SDK makes itself.
 * HTTPS only, no credentials, no private or link-local targets, no redirects.
 */

export const VALID8_API_TIMEOUT_MS = 8_000;
export const VALID8_TARGET_TIMEOUT_MS = 30_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 1_048_576;
const DNS_TIMEOUT_MS = 2_000;

const BLOCKED_NAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata",
  "metadata.google.internal",
  "instance-data",
]);

// Built-in first-party API hosts. Proxy and VPN tools can map these names to a
// private fake-IP range, so the resolved-address step is skipped for them only.
const FIRST_PARTY_HOSTS = new Set(["valid8tion.xyz", "quicksilveralgo.com"]);

export function isFirstPartyHost(hostname: string): boolean {
  return FIRST_PARTY_HOSTS.has(stripHost(hostname));
}

export class SafeUrlError extends Error {
  readonly code: string;

  constructor(code: string) {
    super(code);
    this.name = "SafeUrlError";
    this.code = code;
  }
}

function stripHost(hostname: string): string {
  let host = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  return host;
}

function ipv4ToInt(host: string): number | null {
  const parts = host.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const value = Number(part);
    if (!Number.isInteger(value) || value < 0 || value > 255) return null;
    nums.push(value);
  }
  return (((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3]) >>> 0);
}

function inCidr(value: number, base: number, bits: number): boolean {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (value & mask) === (base & mask);
}

function ipv4(a: number, b: number, c: number, d: number): number {
  return (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
}

function blockedIpv4(value: number): boolean {
  const ranges: Array<[number, number]> = [
    [ipv4(0, 0, 0, 0), 8],
    [ipv4(10, 0, 0, 0), 8],
    [ipv4(100, 64, 0, 0), 10],
    [ipv4(127, 0, 0, 0), 8],
    [ipv4(169, 254, 0, 0), 16],
    [ipv4(172, 16, 0, 0), 12],
    [ipv4(192, 0, 0, 0), 24],
    [ipv4(192, 0, 2, 0), 24],
    [ipv4(192, 88, 99, 0), 24],
    [ipv4(192, 168, 0, 0), 16],
    [ipv4(198, 18, 0, 0), 15],
    [ipv4(198, 51, 100, 0), 24],
    [ipv4(203, 0, 113, 0), 24],
    [ipv4(224, 0, 0, 0), 4],
    [ipv4(240, 0, 0, 0), 4],
  ];
  if (value === ipv4(255, 255, 255, 255)) return true;
  return ranges.some(([base, bits]) => inCidr(value, base, bits));
}

function parseIpv6(host: string): bigint | null {
  const bare = host.split("%")[0];
  let text = bare;
  const v4 = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const mapped = ipv4ToInt(v4[1]);
    if (mapped == null) return null;
    const hi = ((mapped >>> 16) & 0xffff).toString(16);
    const lo = (mapped & 0xffff).toString(16);
    text = `${text.slice(0, v4.index)}${hi}:${lo}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  if (halves.length === 1 && left.length !== 8) return null;
  const missing = 8 - left.length - right.length;
  if (halves.length === 2 && missing < 1) return null;
  if (missing < 0) return null;
  const groups = halves.length === 2 ? [...left, ...Array(missing).fill("0"), ...right] : left;
  if (groups.length !== 8) return null;
  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    value = (value << 16n) + BigInt(parseInt(group, 16));
  }
  return value;
}

function inIpv6(value: bigint, base: bigint, bits: number): boolean {
  const shift = 128n - BigInt(bits);
  return value >> shift === base >> shift;
}

function blockedIpv6(value: bigint): boolean {
  if (value === 0n || value === 1n) return true;
  if ((value >> 32n) === 0xffffn) return blockedIpv4(Number(value & 0xffffffffn));
  return (
    inIpv6(value, 0xfe80n << 112n, 10) ||
    inIpv6(value, 0xfcn << 120n, 7) ||
    inIpv6(value, 0xffn << 120n, 8) ||
    inIpv6(value, 0x64ff9bn << 96n, 96) ||
    inIpv6(value, 0x100n << 112n, 64) ||
    inIpv6(value, 0x20010db8n << 96n, 32)
  );
}

export function isBlockedAddress(host: string): boolean {
  const normalized = stripHost(host);
  if (/^\d+\.\d+\.\d+\.\d+$/.test(normalized)) {
    const value = ipv4ToInt(normalized);
    return value == null || blockedIpv4(value);
  }
  if (normalized.includes(":")) {
    const parsed = parseIpv6(normalized);
    return parsed == null || blockedIpv6(parsed);
  }
  return false;
}

function blockedName(host: string): boolean {
  return (
    !host ||
    BLOCKED_NAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    /^\d+$/.test(host)
  );
}

export function assertPublicHttpsUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SafeUrlError("url_invalid");
  }
  if (url.protocol !== "https:") throw new SafeUrlError("url_scheme_not_allowed");
  if (url.username || url.password) throw new SafeUrlError("url_credentials_not_allowed");
  const host = stripHost(url.hostname);
  if (blockedName(host) || isBlockedAddress(host)) throw new SafeUrlError("url_address_not_allowed");
  const port = url.port ? Number(url.port) : 443;
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new SafeUrlError("url_port_not_allowed");
  return url;
}

export function boundedTimeout(value: number | undefined, fallback: number): number {
  if (value == null || !Number.isFinite(value)) return fallback;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.floor(value)));
}

async function assertResolvedPublic(url: URL): Promise<void> {
  const host = stripHost(url.hostname);
  if (isBlockedAddress(host)) throw new SafeUrlError("url_address_not_allowed");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) return;
  let lookup: (hostname: string, options: { all: true; verbatim: true }) => Promise<Array<{ address: string }>>;
  try {
    const dns = await import("node:dns/promises");
    lookup = dns.lookup;
  } catch {
    throw new SafeUrlError("dns_unavailable");
  }
  let records: Array<{ address: string }>;
  try {
    records = await Promise.race([
      lookup(host, { all: true, verbatim: true }),
      new Promise<never>((_resolve, reject) => {
        const timer = setTimeout(() => reject(new SafeUrlError("dns_timeout")), DNS_TIMEOUT_MS);
        if (typeof (timer as { unref?: () => void }).unref === "function") {
          (timer as { unref: () => void }).unref();
        }
      }),
    ]);
  } catch (caught) {
    if (caught instanceof SafeUrlError) throw caught;
    throw new SafeUrlError("dns_failed");
  }
  if (!records.length) throw new SafeUrlError("dns_empty");
  for (const record of records) {
    if (isBlockedAddress(record.address)) throw new SafeUrlError("url_address_not_allowed");
  }
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

/** Fetch with a hard timeout, no redirects, and a public HTTPS target. */
export async function safeFetch(
  fetchImpl: typeof fetch,
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  timeoutMs: number,
  resolveDns = false
): Promise<Response> {
  const url = assertPublicHttpsUrl(requestUrl(input));
  if ((resolveDns || fetchImpl === globalThis.fetch) && !isFirstPartyHost(url.hostname)) {
    await assertResolvedPublic(url);
  }
  const ms = boundedTimeout(timeoutMs, VALID8_API_TIMEOUT_MS);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), ms);
  if (typeof (timer as { unref?: () => void }).unref === "function") {
    (timer as { unref: () => void }).unref();
  }
  const parent = init?.signal;
  const onParentAbort = () => controller.abort();
  if (parent) {
    if (parent.aborted) controller.abort();
    else parent.addEventListener("abort", onParentAbort, { once: true });
  }
  try {
    const response = await fetchImpl(input, {
      ...init,
      redirect: "error",
      signal: controller.signal,
    });
    const lengthHeader = response.headers.get("content-length");
    if (lengthHeader && /^\d+$/.test(lengthHeader) && Number(lengthHeader) > MAX_RESPONSE_BYTES) {
      throw new SafeUrlError("response_too_large");
    }
    return response;
  } finally {
    clearTimeout(timer);
    parent?.removeEventListener("abort", onParentAbort);
  }
}
