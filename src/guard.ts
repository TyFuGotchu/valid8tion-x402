import { integratorHeaders } from "./attribution.js";
import type { LiabilityArtifact, LiabilityGuardDecision } from "./liability.js";

/**
 * Drop-in pre-settlement guard for Facilitators, Routers, and Agent runtimes.
 * Wraps a fetch implementation and runs Valid8 authorize-intent in shadow or enforce mode.
 */

export type Valid8GuardMode = "shadow" | "enforce";
export type Valid8GuardOnUnavailable = "block" | "allow";
export type Valid8GuardDecision = LiabilityGuardDecision | "UNAVAILABLE";

export interface Valid8GuardOnchainPassRequest {
  enabled: boolean;
  verifyingContract: string;
  account: string;
  nonce: string;
  ttlSeconds?: number;
}

export interface Valid8GuardTerms {
  expectedHost: string;
  resource: string;
  payTo: string;
  /** Optional CAIP-2 network. Valid8 defaults to eip155:8453. */
  network?: string;
  /** Optional asset address, native marker, or CAIP-19 id. */
  asset?: string;
  /** Integer token base units. */
  maxAmount: string | number | bigint;
}

export interface Valid8GuardDecisionResult {
  decision: Valid8GuardDecision;
  liabilityArtifact: LiabilityArtifact | null;
  onchainPass: Record<string, unknown> | null;
  receiptHash: string | null;
  authorization: Record<string, unknown> | null;
  unavailable: boolean;
  blocked: boolean;
  error?: string;
}

export interface WithValid8GuardConfig {
  mode: Valid8GuardMode;
  /** Valid $VLD8 v8_live_ API key for zero per-call fees across networks. Sent as X-Valid8-Key. */
  apiKey?: string;
  /** Optional integrator id sent as X-Valid8-Integrator. */
  integrator?: string;
  /** Called with every decision and full liability artifact, including shadow and timeout results. */
  onDecision?: (result: Valid8GuardDecisionResult) => void | Promise<void>;
  /** Static terms or a resolver for each underlying request. */
  terms?:
    | Valid8GuardTerms
    | ((input: RequestInfo | URL, init?: RequestInit) => Valid8GuardTerms | Promise<Valid8GuardTerms>);
  /** Flat terms fields. Ignored when `terms` is supplied. */
  expectedHost?: string;
  resource?: string;
  payTo?: string;
  network?: string;
  asset?: string;
  maxAmount?: string | number | bigint;
  /** Optional Phase 1 onchainPass request forwarded to authorize-intent. */
  onchainPass?: Valid8GuardOnchainPassRequest;
  /** Enforce mode behavior when Valid8 is unreachable, times out, or returns an unusable response. Default: "block". */
  onUnavailable?: Valid8GuardOnUnavailable;
  /** Valid8 API origin. Default: https://quicksilveralgo.com */
  baseUrl?: string;
  /** Fetch implementation used for the Valid8 authorize-intent call. */
  fetch?: typeof fetch;
  /** Timeout for the Valid8 call in milliseconds. Default: 3000. */
  timeoutMs?: number;
}

export type Valid8GuardFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const DEFAULT_BASE_URL = "https://quicksilveralgo.com";
const DEFAULT_TIMEOUT_MS = 3_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function errorMessage(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  return "valid8_unavailable";
}

async function resolveTerms(
  config: WithValid8GuardConfig,
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<Valid8GuardTerms> {
  let raw: Partial<Valid8GuardTerms> & { resource?: string; maxAmount?: string | number | bigint };
  if (typeof config.terms === "function") {
    raw = await config.terms(input, init);
  } else if (config.terms) {
    raw = config.terms;
  } else {
    raw = {
      ...(config.expectedHost !== undefined ? { expectedHost: config.expectedHost } : {}),
      ...(config.resource !== undefined ? { resource: config.resource } : {}),
      ...(config.payTo !== undefined ? { payTo: config.payTo } : {}),
      ...(config.network !== undefined ? { network: config.network } : {}),
      ...(config.asset !== undefined ? { asset: config.asset } : {}),
      ...(config.maxAmount !== undefined ? { maxAmount: config.maxAmount } : {}),
    };
  }

  const url = requestUrl(input);
  const resource = raw.resource ?? url;
  let expectedHost = raw.expectedHost;
  if (!expectedHost) {
    try {
      expectedHost = new URL(resource).hostname.toLowerCase();
    } catch {
      expectedHost = "";
    }
  }
  if (!raw.payTo || typeof raw.payTo !== "string") throw new Error("valid8_guard_payTo_required");
  if (raw.maxAmount === undefined || raw.maxAmount === null || raw.maxAmount === "") {
    throw new Error("valid8_guard_maxAmount_required");
  }
  if (!expectedHost) throw new Error("valid8_guard_expectedHost_required");
  if (!resource) throw new Error("valid8_guard_resource_required");

  return {
    expectedHost,
    resource,
    payTo: raw.payTo,
    ...(raw.network !== undefined ? { network: raw.network } : {}),
    ...(raw.asset !== undefined ? { asset: raw.asset } : {}),
    maxAmount: raw.maxAmount,
  };
}

async function requestValid8(
  config: WithValid8GuardConfig,
  terms: Valid8GuardTerms
): Promise<Record<string, unknown>> {
  const fetchImpl = config.fetch ?? (typeof fetch === "function" ? fetch : undefined);
  if (!fetchImpl) throw new Error("valid8_fetch_unavailable");

  const baseUrl = (config.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, "");
  const headers: Record<string, string> = {
    "content-type": "application/json",
    accept: "application/json",
    ...integratorHeaders(config.integrator),
  };
  if (config.apiKey) headers["X-Valid8-Key"] = config.apiKey;

  const body: Record<string, unknown> = {
    expectedHost: terms.expectedHost,
    resource: terms.resource,
    payTo: terms.payTo,
    maxAmount: String(terms.maxAmount),
  };
  if (terms.network !== undefined) body.network = terms.network;
  if (terms.asset !== undefined) body.asset = terms.asset;
  if (config.onchainPass !== undefined) body.onchainPass = config.onchainPass;

  const timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | undefined;

  let response: Response;
  try {
    response = await Promise.race([
      fetchImpl(`${baseUrl}/api/x402/authorize-intent`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        ...(controller ? { signal: controller.signal } : {}),
      }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          controller?.abort();
          reject(new Error("valid8_timeout"));
        }, timeoutMs);
      }),
    ]);
  } catch (error) {
    throw new Error(errorMessage(error));
  } finally {
    if (timer) clearTimeout(timer);
  }

  if (response.status === 402) throw new Error("valid8_payment_required");
  const parsed: unknown = await response.json().catch(() => null);
  if (!response.ok || !isRecord(parsed)) {
    const detail = isRecord(parsed) && typeof parsed.message === "string" ? parsed.message : `HTTP ${response.status}`;
    throw new Error(`valid8_http_${response.status}: ${detail}`);
  }
  if (!isRecord(parsed.liabilityArtifact)) throw new Error("valid8_artifact_missing");
  return parsed;
}

async function evaluate(
  config: WithValid8GuardConfig,
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<Valid8GuardDecisionResult> {
  try {
    const terms = await resolveTerms(config, input, init);
    const parsed = await requestValid8(config, terms);
    const artifact = parsed.liabilityArtifact as unknown as LiabilityArtifact;
    if (artifact.decision !== "ALLOW" && artifact.decision !== "HOLD" && artifact.decision !== "DENY") {
      throw new Error("valid8_artifact_invalid_decision");
    }
    return {
      decision: artifact.decision,
      liabilityArtifact: artifact,
      onchainPass: isRecord(parsed.onchainPass) ? parsed.onchainPass : null,
      receiptHash: typeof parsed.receiptHash === "string" ? parsed.receiptHash : null,
      authorization: isRecord(parsed.authorization) ? parsed.authorization : null,
      unavailable: false,
      blocked: false,
    };
  } catch (error) {
    return {
      decision: "UNAVAILABLE",
      liabilityArtifact: null,
      onchainPass: null,
      receiptHash: null,
      authorization: null,
      unavailable: true,
      blocked: false,
      error: errorMessage(error),
    };
  }
}

async function notify(
  config: WithValid8GuardConfig,
  result: Valid8GuardDecisionResult
): Promise<void> {
  if (!config.onDecision) return;
  try {
    await config.onDecision(result);
  } catch {
    // Observer errors never change the request outcome.
  }
}

function blockedResponse(result: Valid8GuardDecisionResult): Response {
  const status = result.unavailable ? 503 : 403;
  const body = {
    error: result.unavailable ? "valid8_guard_unavailable" : "valid8_guard_blocked",
    decision: result.decision,
    reasonCodes: result.liabilityArtifact?.reasonCodes ?? [],
    artifactId: result.liabilityArtifact?.artifactId ?? null,
    ...(result.error ? { detail: result.error } : {}),
  };
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "x-valid8-guard-mode": "enforce",
      "x-valid8-decision": result.decision,
    },
  });
}

/**
 * Wrap a fetch implementation with Valid8 pre-settlement authorization.
 *
 * shadow: the underlying request is never blocked. Valid8 runs in the background. onDecision fires
 * with the full liability artifact, or with decision "UNAVAILABLE" on a timeout or error.
 *
 * enforce: DENY and HOLD block the request with a synthetic response before the underlying fetch
 * runs. A timeout or Valid8 failure follows onUnavailable ("block" by default, or "allow").
 */
export function withValid8Guard(
  fetchFn: typeof fetch,
  config: WithValid8GuardConfig
): Valid8GuardFetch {
  if (config.mode !== "shadow" && config.mode !== "enforce") {
    throw new Error("withValid8Guard mode must be \"shadow\" or \"enforce\"");
  }
  if (typeof fetchFn !== "function") throw new Error("withValid8Guard needs a fetch function");

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    if (config.mode === "shadow") {
      // Non-blocking: start the authorization check and return the underlying request at once.
      void evaluate(config, input, init).then((result) => notify(config, result));
      return fetchFn(input, init);
    }

    const result = await evaluate(config, input, init);
    await notify(config, result);

    if (result.decision === "ALLOW") {
      return fetchFn(input, init);
    }
    if (result.unavailable && config.onUnavailable === "allow") {
      return fetchFn(input, init);
    }
    return blockedResponse(result);
  };
}
