import { createHash, randomUUID } from "node:crypto";
import { integratorHeaders } from "./attribution.js";
import { VALID8_API_TIMEOUT_MS, safeFetch } from "./safe-fetch.js";
import {
  createSettlementTelemetryQueue,
  type SettlementTelemetryQueue,
  type SettlementTelemetryQueueOptions,
} from "./telemetry.js";

export type AgentIdInput = bigint | number | string;

export interface FacilitatorCircuitBreakerOptions {
  /** Valid8 API origin. Defaults to https://quicksilveralgo.com. */
  baseUrl?: string;
  /** Minimum Valid8 health score required to settle. Defaults to 60. */
  minHealthScore?: number;
  /** Block when the seller payTo does not match the registered agent wallet. Defaults to true. */
  requirePayToMatch?: boolean;
  /** Status labels that block settlement. Defaults to ["offline", "degraded"]. */
  blockStatuses?: string[];
  /** In-memory decision cache TTL in milliseconds. Defaults to 30000. */
  cacheTtlMs?: number;
  /** Hard per-lookup timeout in milliseconds. Defaults to 250. */
  timeoutMs?: number;
  /** Allow settlement when the Valid8 lookup fails or the agent is unresolved. Defaults to false. */
  failOpen?: boolean;
  /** Optional Valid8 API key sent as X-Valid8-Key. */
  apiKey?: string;
  /** Optional $VLD8 wallet sent as X-Valid8-Wallet. */
  wallet?: string;
  /** Optional integrator id sent as X-Valid8-Integrator. */
  integrator?: string;
  /** Custom fetch implementation. Defaults to global fetch. */
  fetch?: typeof fetch;
  /** Custom clock in Unix milliseconds. Defaults to Date.now. */
  now?: () => number;
}

export interface CheckBeforeSettleInput {
  agentId?: AgentIdInput;
  payTo?: string;
  endpointUrl?: string;
  network?: string;
}

export interface FacilitatorCircuitBreakerResult {
  allowed: boolean;
  reason: string;
  agentId?: string;
  status?: string;
  healthScore?: number;
  verifiedPayTo?: string;
  checkedAt: string;
  cached: boolean;
}

export interface FacilitatorCircuitBreaker {
  checkBeforeSettle(input: CheckBeforeSettleInput): Promise<FacilitatorCircuitBreakerResult>;
  clearCache(): void;
}

interface HealthSnapshot {
  agentId: string;
  score: number | null;
  status: string | null;
  decision: string | null;
  spoofed: boolean;
  payToMismatch: boolean;
  wallet: string | null;
}

const DEFAULT_BASE_URL = "https://quicksilveralgo.com";
const DEFAULT_MIN_HEALTH_SCORE = 60;
const DEFAULT_REQUIRE_PAY_TO_MATCH = true;
const DEFAULT_BLOCK_STATUSES = ["offline", "degraded"];
const DEFAULT_CACHE_TTL_MS = 30_000;
const DEFAULT_TIMEOUT_MS = 250;

function trimBase(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function normalizeAgentId(value: unknown): string | null {
  if (typeof value === "bigint") return value >= 0n ? value.toString() : null;
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? String(value) : null;
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (/^\d+$/.test(trimmed)) return BigInt(trimmed).toString();
  }
  return null;
}

function normalizeAddress(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return /^0x[0-9a-fA-F]{40}$/.test(trimmed) ? trimmed.toLowerCase() : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function unwrapHealthBody(body: unknown): Record<string, unknown> | null {
  if (!isRecord(body)) return null;
  for (const key of ["data", "agent", "health"]) {
    const nested = body[key];
    if (isRecord(nested)) return nested;
  }
  return body;
}

function agentIdFromUrl(rawUrl: string | undefined): string | null {
  if (!rawUrl) return null;
  try {
    const url = new URL(rawUrl);
    for (const key of ["agentId", "agent_id", "agent"]) {
      const id = normalizeAgentId(url.searchParams.get(key));
      if (id) return id;
    }
    const match = url.pathname.match(/\/(?:agents?)\/(\d+)(?:\/|$)/i);
    if (match) return normalizeAgentId(match[1]);
  } catch {
    return null;
  }
  return null;
}

function parseHealthSnapshot(agentId: string, raw: Record<string, unknown>): HealthSnapshot {
  const scoreNumber = Number(raw.score);
  const score =
    raw.score == null || raw.score === "" || !Number.isFinite(scoreNumber) ? null : scoreNumber;
  const statusRaw = raw.status ?? raw.statusLabel ?? raw.status_label ?? raw.health;
  const status = typeof statusRaw === "string" ? statusRaw : null;
  const decisionRaw = raw.decision ?? raw.verdict;
  let decision = typeof decisionRaw === "string" ? decisionRaw.trim().toUpperCase() : null;
  if (decision === "GO") decision = "NO_KNOWN_ISSUES";
  else if (decision === "CAUTION") decision = "REVIEW";
  else if (decision === "AVOID") decision = "BLOCK";
  const offerCheck = isRecord(raw.offerCheck) ? raw.offerCheck : null;
  const wallet =
    normalizeAddress(raw.agentWallet) ??
    normalizeAddress(raw.agent_wallet) ??
    normalizeAddress(raw.payTo) ??
    normalizeAddress(raw.pay_to) ??
    normalizeAddress(offerCheck?.payTo);
  const payToMatch = raw.payToMatch ?? offerCheck?.matchesAgentWallet;
  const reasons: string[] = [];
  if (Array.isArray(raw.reasons)) {
    for (const reason of raw.reasons) {
      if (typeof reason === "string" && reason.trim()) reasons.push(reason.trim());
    }
  }
  const spoofed =
    raw.spoofed === true ||
    raw.payToMismatch === true ||
    raw.agentWalletBinding === "mismatch";
  const payToMismatch =
    spoofed ||
    payToMatch === false ||
    (decision === "BLOCK" && reasons.some((reason) => /payto|spoof|mismatch/i.test(reason)));
  return { agentId, score, status, decision, spoofed, payToMismatch, wallet };
}

function cachedCopy(
  result: FacilitatorCircuitBreakerResult,
  cached: boolean,
  checkedAt: string
): FacilitatorCircuitBreakerResult {
  return { ...result, cached, checkedAt };
}

/**
 * Create a read-only pre-settlement circuit breaker for x402 facilitators.
 * Results are cached in memory for a short TTL so hot settlement paths add near-zero latency.
 */
export function createFacilitatorCircuitBreaker(
  options: FacilitatorCircuitBreakerOptions = {}
): FacilitatorCircuitBreaker {
  const baseUrl = trimBase(options.baseUrl ?? DEFAULT_BASE_URL) || DEFAULT_BASE_URL;
  const minHealthScore = options.minHealthScore ?? DEFAULT_MIN_HEALTH_SCORE;
  const requirePayToMatch = options.requirePayToMatch ?? DEFAULT_REQUIRE_PAY_TO_MATCH;
  const blockStatuses = new Set(
    (options.blockStatuses ?? DEFAULT_BLOCK_STATUSES).map((status) => status.trim().toLowerCase())
  );
  const cacheTtlMs = Math.max(0, options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS);
  const timeoutMs = Math.max(1, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const failOpen = options.failOpen ?? false;
  const fetchImpl = options.fetch ?? fetch;
  const now = options.now ?? (() => Date.now());
  const apiKey = options.apiKey?.trim();
  const wallet = options.wallet?.trim();
  const cache = new Map<string, { expiresAt: number; result: FacilitatorCircuitBreakerResult }>();

  function requestHeaders(): Record<string, string> {
    const headers: Record<string, string> = { accept: "application/json" };
    if (apiKey) headers["x-valid8-key"] = apiKey;
    if (wallet) headers["x-valid8-wallet"] = wallet;
    return { ...headers, ...integratorHeaders(options.integrator) };
  }

  function timedOutResult(agentId?: string): FacilitatorCircuitBreakerResult {
    return {
      allowed: failOpen,
      reason: "timeout",
      ...(agentId ? { agentId } : {}),
      checkedAt: new Date(now()).toISOString(),
      cached: false,
    };
  }

  function decide(
    input: CheckBeforeSettleInput,
    agentId: string | undefined,
    snapshot: HealthSnapshot | null,
    failureReason: string
  ): FacilitatorCircuitBreakerResult {
    const checkedAt = new Date(now()).toISOString();
    const block = (reason: string): FacilitatorCircuitBreakerResult => ({
      allowed: false,
      reason,
      ...(agentId ? { agentId } : {}),
      ...(snapshot?.status ? { status: snapshot.status } : {}),
      ...(snapshot?.score != null ? { healthScore: snapshot.score } : {}),
      ...(snapshot?.wallet ? { verifiedPayTo: snapshot.wallet } : {}),
      checkedAt,
      cached: false,
    });
    const allow = (reason: string): FacilitatorCircuitBreakerResult => ({
      allowed: true,
      reason,
      ...(agentId ? { agentId } : {}),
      ...(snapshot?.status ? { status: snapshot.status } : {}),
      ...(snapshot?.score != null ? { healthScore: snapshot.score } : {}),
      ...(snapshot?.wallet ? { verifiedPayTo: snapshot.wallet } : {}),
      checkedAt,
      cached: false,
    });
    const fail = (reason: string) => (failOpen ? allow(reason) : block(reason));

    if (!agentId) return fail("agent_unresolved");
    if (!snapshot) return fail(failureReason);
    if (snapshot.spoofed || snapshot.payToMismatch) return fail("pay_to_mismatch");

    const statusLower = (snapshot.status ?? "").trim().toLowerCase();
    if (statusLower && blockStatuses.has(statusLower)) return block("status_blocked");
    if (snapshot.decision === "BLOCK") return block("agent_blocked");

    const payTo = normalizeAddress(input.payTo);
    if (requirePayToMatch && payTo) {
      if (snapshot.wallet && snapshot.wallet !== payTo) return block("pay_to_mismatch");
    }

    if (snapshot.score == null) return fail("health_score_unavailable");
    if (snapshot.score < minHealthScore) return block("health_below_minimum");
    return allow("allowed");
  }

  async function lookupAgentId(input: CheckBeforeSettleInput, signal: AbortSignal): Promise<string | null> {
    const direct = normalizeAgentId(input.agentId) ?? agentIdFromUrl(input.endpointUrl);
    if (direct) return direct;
    const query = input.endpointUrl?.trim() || input.payTo?.trim();
    if (!query) return null;
    try {
      const response = await safeFetch(
        fetchImpl,
        `${baseUrl}/api/valid8/lookup?q=${encodeURIComponent(query)}`,
        { method: "GET", headers: requestHeaders(), signal },
        VALID8_API_TIMEOUT_MS
      );
      if (!response.ok) return null;
      const body = (await response.json().catch(() => null)) as Record<string, unknown> | null;
      return normalizeAgentId(body?.agentId ?? body?.agent_id ?? body?.id);
    } catch {
      return null;
    }
  }

  async function fetchHealth(agentId: string, signal: AbortSignal): Promise<HealthSnapshot | null> {
    let response: Response;
    try {
      response = await safeFetch(
        fetchImpl,
        `${baseUrl}/api/v1/agents/${encodeURIComponent(agentId)}/health`,
        { method: "GET", headers: requestHeaders(), signal },
        VALID8_API_TIMEOUT_MS
      );
      if (response.status === 404) {
        response = await safeFetch(
          fetchImpl,
          `${baseUrl}/api/v1/agents/${encodeURIComponent(agentId)}`,
          { method: "GET", headers: requestHeaders(), signal },
          VALID8_API_TIMEOUT_MS
        );
      }
    } catch {
      return null;
    }
    if (!response.ok) return null;
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      return null;
    }
    const record = unwrapHealthBody(body);
    if (!record) return null;
    return parseHealthSnapshot(agentId, record);
  }

  async function checkBeforeSettle(
    input: CheckBeforeSettleInput
  ): Promise<FacilitatorCircuitBreakerResult> {
    const key = [
      normalizeAgentId(input.agentId) ?? "",
      normalizeAddress(input.payTo) ?? input.payTo ?? "",
      input.endpointUrl?.trim() ?? "",
      input.network?.trim() ?? "",
    ].join("|");
    const current = now();
    if (cacheTtlMs > 0) {
      const hit = cache.get(key);
      if (hit && hit.expiresAt > current) {
        return cachedCopy(hit.result, true, new Date(current).toISOString());
      }
    }

    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<{ timedOut: true }>((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve({ timedOut: true });
      }, timeoutMs);
      if (typeof (timer as { unref?: () => void }).unref === "function") {
        (timer as { unref: () => void }).unref();
      }
    });
    const lookup = (async (): Promise<{ timedOut: false; result: FacilitatorCircuitBreakerResult }> => {
      const agentId = (await lookupAgentId(input, controller.signal)) ?? undefined;
      if (controller.signal.aborted) return { timedOut: false, result: timedOutResult(agentId) };
      if (!agentId) {
        return { timedOut: false, result: decide(input, undefined, null, "agent_unresolved") };
      }
      const snapshot = await fetchHealth(agentId, controller.signal);
      if (controller.signal.aborted) return { timedOut: false, result: timedOutResult(agentId) };
      return {
        timedOut: false,
        result: decide(input, agentId, snapshot, snapshot ? "health_unavailable" : "health_unavailable"),
      };
    })();
    lookup.catch(() => undefined);
    const raced = await Promise.race([lookup, timeout]);
    if (timer) clearTimeout(timer);
    if (raced.timedOut) return timedOutResult();
    const result = raced.result;
    if (cacheTtlMs > 0 && result.reason !== "timeout") {
      cache.set(key, { expiresAt: current + cacheTtlMs, result });
    }
    return result;
  }

  return {
    checkBeforeSettle,
    clearCache() {
      cache.clear();
    },
  };
}

export interface FacilitatorLike {
  settle: (...args: never[]) => Promise<unknown>;
  verify?: (...args: never[]) => Promise<unknown>;
  [key: string]: unknown;
}

export interface FacilitatorAdapterTimeouts {
  verifyMs?: number;
  beforeSettleMs?: number;
  recordMs?: number;
}

export interface FacilitatorAttestation {
  version: 1;
  allowed: boolean;
  reason: string;
  agentId?: string;
  payTo?: string;
  checkedAt: string;
  expiresAt: string;
  payload: string;
  signer: string | null;
  signature: string | null;
  signed: boolean;
}

export interface FacilitatorAdapterOptions extends WrapFacilitatorSettleOptions {
  /** Explicit per-method timeouts. Defaults: verify 3000 ms, beforeSettle 5000 ms, record 2000 ms. */
  timeouts?: FacilitatorAdapterTimeouts;
  /** Optional signer for the short-TTL beforeSettle attestation. */
  attestationSigner?: {
    address: string;
    signMessage: (args: { message: string }) => Promise<string>;
  };
  /** Short attestation lifetime in seconds. Default 60, capped at 300. */
  attestationTtlSeconds?: number;
}

export interface FacilitatorAdapter {
  /** Read-only pre-settlement check. Never commits payment state. */
  verify(input: CheckBeforeSettleInput): Promise<FacilitatorCircuitBreakerResult & { timedOut: boolean }>;
  /** Read-only check plus a short-TTL attestation. Fails open or closed per options.failOpen. */
  beforeSettle(input: CheckBeforeSettleInput): Promise<FacilitatorCircuitBreakerResult & { timedOut: boolean; attestation: FacilitatorAttestation }>;
  /** Records settlement facts in memory. Never fails the settlement path. */
  recordSettlement(input: Record<string, unknown>): Promise<{ recorded: boolean; id: string | null; reason: string }>;
  /** Records delivery facts separately from settlement state. */
  recordDelivery(input: Record<string, unknown>): Promise<{ recorded: boolean; id: string | null; reason: string }>;
  valid8CircuitBreaker: FacilitatorCircuitBreaker;
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<{ timedOut: false; value: T } | { timedOut: true }> {
  return new Promise((resolve) => {
    let done = false;
    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      resolve({ timedOut: true });
    }, Math.max(1, ms));
    promise.then(
      (value) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ timedOut: false, value });
      },
      () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        resolve({ timedOut: true });
      }
    );
  });
}

/**
 * Adapter surface aligned to verify -> beforeSettle -> recordSettlement -> recordDelivery.
 * Timeout/failure behavior:
 * - verify: read-only. On timeout or error it returns allowed = options.failOpen (default false).
 * - beforeSettle: same, plus a short-TTL attestation. On error it returns the fail-open/closed decision.
 * - recordSettlement / recordDelivery: bounded in-memory write with a timeout. They never throw;
 *   they return { recorded: false, reason } so a logging failure never hides a settled response.
 */
export function createValid8FacilitatorAdapter(
  facilitator: FacilitatorLike,
  options: FacilitatorAdapterOptions = {}
): FacilitatorAdapter {
  const breaker = options.breaker ?? createFacilitatorCircuitBreaker(options);
  const verifyMs = Math.max(1, options.timeouts?.verifyMs ?? 3000);
  const beforeSettleMs = Math.max(1, options.timeouts?.beforeSettleMs ?? 5000);
  const recordMs = Math.max(1, options.timeouts?.recordMs ?? 2000);
  const failOpen = options.failOpen === true;
  const ttlSeconds = Math.max(1, Math.min(300, options.attestationTtlSeconds ?? 60));
  const now = options.now ?? (() => Date.now());
  const settlements = new Map<string, Record<string, unknown>>();
  const deliveries = new Map<string, Record<string, unknown>>();
  void facilitator;

  function failure(): FacilitatorCircuitBreakerResult {
    return {
      allowed: failOpen,
      reason: "health_unavailable",
      checkedAt: new Date(now()).toISOString(),
      cached: false,
    };
  }

  async function verify(input: CheckBeforeSettleInput) {
    const result = await withTimeout(breaker.checkBeforeSettle(input), verifyMs);
    if (result.timedOut) return { ...failure(), reason: "timeout", timedOut: true };
    return { ...result.value, timedOut: false };
  }

  async function beforeSettle(input: CheckBeforeSettleInput) {
    const result = await withTimeout(breaker.checkBeforeSettle(input), beforeSettleMs);
    const checkedAt = new Date(now());
    const base = result.timedOut ? { ...failure(), reason: "timeout", timedOut: true } : { ...result.value, timedOut: false };
    const expiresAt = new Date(checkedAt.getTime() + ttlSeconds * 1000).toISOString();
    const payload = JSON.stringify({
      v: 1,
      allowed: base.allowed,
      reason: base.reason,
      ...(base.agentId ? { agentId: base.agentId } : {}),
      ...(input.payTo ? { payTo: input.payTo.toLowerCase() } : {}),
      checkedAt: checkedAt.toISOString(),
      expiresAt,
    });
    let signature: string | null = null;
    if (options.attestationSigner) {
      try {
        signature = await withTimeout(options.attestationSigner.signMessage({ message: payload }), recordMs).then((r) =>
          r.timedOut ? null : r.value
        );
      } catch {
        signature = null;
      }
    }
    return {
      ...base,
      attestation: {
        version: 1 as const,
        allowed: base.allowed,
        reason: base.reason,
        ...(base.agentId ? { agentId: base.agentId } : {}),
        ...(input.payTo ? { payTo: input.payTo.toLowerCase() } : {}),
        checkedAt: checkedAt.toISOString(),
        expiresAt,
        payload,
        signer: options.attestationSigner?.address.toLowerCase() ?? null,
        signature,
        signed: Boolean(signature),
      },
    };
  }

  function keyFor(input: Record<string, unknown>, prefix: string): string | null {
    const raw = input.paymentReference ?? input.transactionHash ?? input.operationId ?? input.nonce;
    return typeof raw === "string" && raw.trim() ? `${prefix}:${raw.trim().toLowerCase()}` : null;
  }

  async function record(input: Record<string, unknown>, store: Map<string, Record<string, unknown>>, prefix: string) {
    const id = keyFor(input, prefix);
    if (!id) return { recorded: false, id: null, reason: "identifier_required" };
    if (store.has(id)) return { recorded: true, id, reason: "already_recorded" };
    const run = async () => {
      store.set(id, { ...input, recordedAt: new Date(now()).toISOString() });
      return { recorded: true, id, reason: "recorded" };
    };
    try {
      const result = await withTimeout(run(), recordMs);
      if (result.timedOut) return { recorded: false, id, reason: "timeout" };
      return result.value;
    } catch {
      return { recorded: false, id, reason: "record_failed" };
    }
  }

  return {
    verify,
    beforeSettle,
    recordSettlement: (input) => record(input, settlements, "settlement"),
    recordDelivery: (input) => record(input, deliveries, "delivery"),
    valid8CircuitBreaker: breaker,
  };
}

export interface WrapFacilitatorSettleOptions extends FacilitatorCircuitBreakerOptions {
  /** Existing breaker instance to reuse. */
  breaker?: FacilitatorCircuitBreaker;
  agentId?: AgentIdInput;
  endpointUrl?: string;
  getAgentId?: (paymentPayload: unknown, paymentRequirements: unknown) => AgentIdInput | undefined;
  getPayTo?: (paymentPayload: unknown, paymentRequirements: unknown) => string | undefined;
  getEndpointUrl?: (paymentPayload: unknown, paymentRequirements: unknown) => string | undefined;
  getNetwork?: (paymentPayload: unknown, paymentRequirements: unknown) => string | undefined;
}

function asRecord(value: unknown): Record<string, unknown> {
  return isRecord(value) ? value : {};
}

function readString(record: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.trim()) return value.trim();
  }
  return undefined;
}

function findNestedString(
  record: Record<string, unknown>,
  keys: string[],
  nestedKeys: string[]
): string | undefined {
  const direct = readString(record, keys);
  if (direct) return direct;
  for (const nestedKey of nestedKeys) {
    const nested = record[nestedKey];
    if (Array.isArray(nested) && nested.length > 0) {
      const found = readString(asRecord(nested[0]), keys);
      if (found) return found;
    } else if (isRecord(nested)) {
      const found = readString(nested, keys);
      if (found) return found;
    }
  }
  return undefined;
}

/**
 * Wrap any standard x402 facilitator object ({ verify, settle }) so settle() runs
 * checkBeforeSettle() first and returns a structured rejection before broadcasting
 * a USDC transferWithAuthorization when the seller fails Valid8.
 */
export function wrapFacilitatorSettle<T extends FacilitatorLike>(
  facilitator: T,
  options: WrapFacilitatorSettleOptions = {}
): T & FacilitatorAdapter & {
  settle: (...args: unknown[]) => Promise<unknown>;
  valid8CircuitBreaker: FacilitatorCircuitBreaker;
} {
  const breaker = options.breaker ?? createFacilitatorCircuitBreaker(options);
  const adapter = createValid8FacilitatorAdapter(facilitator, { ...options, breaker });
  const wrapped = {
    verify: adapter.verify,
    beforeSettle: adapter.beforeSettle,
    recordSettlement: adapter.recordSettlement,
    recordDelivery: adapter.recordDelivery,
    ...facilitator,
    async settle(...args: unknown[]): Promise<unknown> {
      const paymentPayload = args[0];
      const paymentRequirements = args[1];
      const payload = asRecord(paymentPayload);
      const requirements = asRecord(paymentRequirements);
      const payTo =
        options.getPayTo?.(paymentPayload, paymentRequirements) ??
        findNestedString(requirements, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]) ??
        findNestedString(payload, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]);
      const network =
        options.getNetwork?.(paymentPayload, paymentRequirements) ??
        readString(requirements, ["network", "chainId"]) ??
        readString(payload, ["network", "chainId"]);
      const endpointUrl =
        options.getEndpointUrl?.(paymentPayload, paymentRequirements) ??
        readString(requirements, ["resource", "resourceUrl", "url"]) ??
        readString(payload, ["resource", "resourceUrl", "url"]) ??
        options.endpointUrl;
      const agentId =
        options.getAgentId?.(paymentPayload, paymentRequirements) ??
        options.agentId ??
        readString(requirements, ["agentId", "agent_id"]) ??
        readString(payload, ["agentId", "agent_id"]) ??
        agentIdFromUrl(endpointUrl) ??
        undefined;

      let check: FacilitatorCircuitBreakerResult;
      try {
        check = await breaker.checkBeforeSettle({ agentId, payTo, endpointUrl, network });
      } catch {
        check = {
          allowed: options.failOpen === true,
          reason: "health_unavailable",
          checkedAt: new Date((options.now ?? Date.now)()).toISOString(),
          cached: false,
        };
      }
      if (!check.allowed) {
        return {
          success: false,
          errorReason: "valid8_circuit_breaker_blocked",
          valid8: check,
        };
      }
      return (facilitator.settle as (...a: unknown[]) => Promise<unknown>).apply(
        facilitator,
        args
      );
    },
    valid8CircuitBreaker: breaker,
  };
  return wrapped as T & FacilitatorAdapter & {
    settle: (...args: unknown[]) => Promise<unknown>;
    valid8CircuitBreaker: FacilitatorCircuitBreaker;
  };
}

export type X402FacilitatorHookMode = "enforce" | "shadow";

/** Minimal shape of an `@x402/core/facilitator` x402Facilitator hook context. */
export interface X402FacilitatorHookContext {
  requirements?: unknown;
  paymentRequirements?: unknown;
  payload?: unknown;
  paymentPayload?: unknown;
  [key: string]: unknown;
}

export type X402FacilitatorHookResult = {
  abort: true;
  reason: string;
  message: string;
};

export type X402FacilitatorHookFn = (
  context: X402FacilitatorHookContext
) => Promise<void | X402FacilitatorHookResult>;

export interface Valid8FacilitatorHookDecision extends FacilitatorCircuitBreakerResult {
  hook: "beforeVerify" | "beforeSettle";
  mode: X402FacilitatorHookMode;
  blocked: boolean;
  payTo?: string;
  network?: string;
  resource?: string;
}

export interface X402FacilitatorHookOptions extends WrapFacilitatorSettleOptions {
  /** "enforce" blocks verified denials; "shadow" only reports telemetry. Defaults to "enforce". */
  mode?: X402FacilitatorHookMode;
  /** Telemetry callback. Runs for every hook decision, including shadow mode. */
  onDecision?: (decision: Valid8FacilitatorHookDecision) => void;
  /** Facilitator identifier applied to async after-settle shadow telemetry. */
  facilitatorId?: string;
  /** Optional zero-latency async after-settle telemetry queue or queue options. */
  telemetry?: SettlementTelemetryQueue | SettlementTelemetryQueueOptions | false;
}

export interface X402FacilitatorHooks {
  mode: X402FacilitatorHookMode;
  failOpen: boolean;
  timeoutMs: number;
  cacheTtlMs: number;
  onBeforeVerify: X402FacilitatorHookFn;
  onBeforeSettle: X402FacilitatorHookFn;
  valid8CircuitBreaker: FacilitatorCircuitBreaker;
}

/** Minimal surface of `@x402/core/facilitator` x402Facilitator. */
export interface X402FacilitatorLike {
  onBeforeVerify?: (hook: X402FacilitatorHookFn) => unknown;
  onBeforeSettle?: (hook: X402FacilitatorHookFn) => unknown;
  onAfterSettle?: (hook: X402FacilitatorHookFn) => unknown;
  [key: string]: unknown;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

/**
 * Build a non-blocking after-settle hook. It extracts settlement facts and calls a
 * synchronous ring-buffer enqueue. It never awaits network I/O and never throws.
 */
function createAfterSettleTelemetryHook(
  facilitatorId: string | undefined,
  queue: SettlementTelemetryQueue,
  now: () => number
): X402FacilitatorHookFn {
  return async (context) => {
    try {
      const requirements = asRecord(context.requirements ?? context.paymentRequirements);
      const payload = asRecord(context.payload ?? context.paymentPayload);
      const result = asRecord(
        context.settlement ?? context.settleResult ?? context.result ?? context.response ?? context
      );
      const authorization = asRecord(payload.authorization ?? payload.permit2 ?? payload.permit);
      const nested = asRecord(result.payment ?? result.receipt);
      const payTo =
        findNestedString(requirements, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]) ??
        findNestedString(payload, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]);
      const network =
        readString(requirements, ["network", "chainId"]) ??
        readString(payload, ["network", "chainId"]);
      const asset =
        readString(requirements, ["asset", "contract"]) ??
        findNestedString(requirements, ["asset", "contract"], ["accepts", "payment", "offer"]) ??
        findNestedString(payload, ["asset", "contract"], ["accepts", "payment", "offer"]);
      const amount =
        readString(requirements, ["amount", "maxAmountRequired", "value"]) ??
        readString(nested, ["amount", "value"]);
      const payer =
        readString(payload, ["payer", "from"]) ??
        readString(authorization, ["from", "payer"]) ??
        readString(result, ["payer"]) ??
        readString(nested, ["payer", "from"]);
      const settlementTx =
        readString(result, ["transaction", "txHash", "transactionHash", "settlementTx"]) ??
        readString(context, ["transaction", "txHash", "transactionHash"]);
      const resource =
        readString(requirements, ["resource", "resourceUrl", "url", "endpointUrl"]) ??
        readString(payload, ["resource", "resourceUrl", "url", "endpointUrl"]);
      const isAddress = (value: string | undefined) => Boolean(value && /^0x[0-9a-fA-F]{40}$/.test(value));
      if (
        !isAddress(payTo) ||
        !isAddress(asset) ||
        !isAddress(payer) ||
        !network ||
        !amount ||
        !/^[0-9]+$/.test(amount) ||
        !settlementTx ||
        !/^0x[0-9a-fA-F]{64}$/.test(settlementTx)
      ) {
        return;
      }
      queue.enqueue({
        ...(facilitatorId ? { facilitatorId } : {}),
        network,
        payer: payer as string,
        payTo: payTo as string,
        asset: asset as string,
        amount,
        resourceHash: `0x${sha256Hex(resource ?? "")}`,
        paymentPayloadHash: `0x${sha256Hex(JSON.stringify(payload))}`,
        settlementTx,
        observedAt: Math.floor(now() / 1000),
        eventId: `evt_${randomUUID().replace(/-/g, "")}`,
      });
    } catch {
      // Shadow telemetry must never interrupt or delay settlement.
    }
  };
}

/**
 * Create before-verify and before-settle hooks for an `@x402/core` v2 facilitator.
 * Hot-path lookups are cached in memory (60s by default) and bounded by a 250ms timeout.
 * The hooks fail open by default, so transient network errors never stop settlement.
 */
export function createX402FacilitatorHooks(
  options: X402FacilitatorHookOptions = {}
): X402FacilitatorHooks {
  const mode = options.mode ?? "enforce";
  const failOpen = options.failOpen ?? true;
  const timeoutMs = Math.max(1, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const cacheTtlMs = Math.max(0, options.cacheTtlMs ?? 60_000);
  const breaker =
    options.breaker ??
    createFacilitatorCircuitBreaker({
      ...options,
      failOpen,
      timeoutMs,
      cacheTtlMs,
    });
  const now = options.now ?? (() => Date.now());

  async function evaluate(
    hook: "beforeVerify" | "beforeSettle",
    context: X402FacilitatorHookContext
  ): Promise<void | X402FacilitatorHookResult> {
    const requirements = asRecord(context.requirements ?? context.paymentRequirements);
    const payload = asRecord(context.payload ?? context.paymentPayload);
    const payTo =
      options.getPayTo?.(payload, requirements) ??
      findNestedString(requirements, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]) ??
      findNestedString(payload, ["payTo", "pay_to", "recipient"], ["accepts", "payment", "offer"]);
    const network =
      options.getNetwork?.(payload, requirements) ??
      readString(requirements, ["network", "chainId"]) ??
      readString(payload, ["network", "chainId"]);
    const resource =
      options.getEndpointUrl?.(payload, requirements) ??
      readString(requirements, ["resource", "resourceUrl", "endpointUrl", "url"]) ??
      readString(payload, ["resource", "resourceUrl", "endpointUrl", "url"]) ??
      options.endpointUrl;
    const agentId =
      options.getAgentId?.(payload, requirements) ??
      options.agentId ??
      readString(requirements, ["agentId", "agent_id"]) ??
      readString(payload, ["agentId", "agent_id"]) ??
      agentIdFromUrl(resource) ??
      undefined;

    let result: FacilitatorCircuitBreakerResult;
    try {
      result = await breaker.checkBeforeSettle({ agentId, payTo, endpointUrl: resource, network });
    } catch {
      result = {
        allowed: failOpen,
        reason: "health_unavailable",
        checkedAt: new Date(now()).toISOString(),
        cached: false,
      };
    }
    const blocked = mode === "enforce" && !result.allowed;
    if (options.onDecision) {
      try {
        options.onDecision({
          ...result,
          hook,
          mode,
          blocked,
          ...(payTo ? { payTo } : {}),
          ...(network ? { network } : {}),
          ...(resource ? { resource } : {}),
        });
      } catch {
        // Telemetry callbacks must never interrupt the facilitator hot path.
      }
    }
    if (!blocked) return;
    return {
      abort: true,
      reason: result.reason,
      message: `Valid8 blocked settlement: ${result.reason}`,
    };
  }

  return {
    mode,
    failOpen,
    timeoutMs,
    cacheTtlMs,
    onBeforeVerify: (context) => evaluate("beforeVerify", context),
    onBeforeSettle: (context) => evaluate("beforeSettle", context),
    valid8CircuitBreaker: breaker,
  };
}

/**
 * Attach Valid8 hooks to an `@x402/core/facilitator` x402Facilitator instance.
 * The facilitator is returned unchanged, with hooks registered on both before-verify
 * and before-settle. Use `mode: "shadow"` to observe production traffic first.
 */
export function attachValid8ToFacilitator<T extends X402FacilitatorLike>(
  facilitator: T,
  options: X402FacilitatorHookOptions = {}
): T & {
  valid8Hooks: X402FacilitatorHooks;
  valid8CircuitBreaker: FacilitatorCircuitBreaker;
  valid8TelemetryQueue?: SettlementTelemetryQueue;
} {
  const hooks = createX402FacilitatorHooks(options);
  if (typeof facilitator.onBeforeVerify === "function") {
    facilitator.onBeforeVerify(hooks.onBeforeVerify);
  }
  if (typeof facilitator.onBeforeSettle === "function") {
    facilitator.onBeforeSettle(hooks.onBeforeSettle);
  }
  let telemetryQueue: SettlementTelemetryQueue | undefined;
  const telemetryOption = options.telemetry;
  if (telemetryOption && typeof (telemetryOption as SettlementTelemetryQueue).enqueue === "function") {
    telemetryQueue = telemetryOption as SettlementTelemetryQueue;
  } else if (telemetryOption && typeof telemetryOption === "object") {
    const queueOptions = telemetryOption as SettlementTelemetryQueueOptions;
    telemetryQueue = createSettlementTelemetryQueue({
      ...queueOptions,
      facilitatorId: queueOptions.facilitatorId ?? options.facilitatorId,
      now: queueOptions.now ?? options.now,
      fetchImpl: queueOptions.fetchImpl ?? options.fetch,
      integrator: queueOptions.integrator ?? options.integrator,
    });
  }
  if (telemetryQueue && typeof facilitator.onAfterSettle === "function") {
    facilitator.onAfterSettle(
      createAfterSettleTelemetryHook(options.facilitatorId, telemetryQueue, options.now ?? (() => Date.now()))
    );
  }
  return Object.assign(facilitator, {
    valid8Hooks: hooks,
    valid8CircuitBreaker: hooks.valid8CircuitBreaker,
    ...(telemetryQueue ? { valid8TelemetryQueue: telemetryQueue } : {}),
  });
}
