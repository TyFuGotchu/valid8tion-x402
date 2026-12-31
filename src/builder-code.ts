/**
 * Optional Base Agent Builder Code registration helper.
 *
 * Calls POST https://api.base.dev/v1/agents/builder-codes with
 * {"walletAddress": "<address>"}. The endpoint is unauthenticated and
 * idempotent. Errors are returned as values, never thrown into a payment flow.
 * This helper never changes a Valid8 verdict. It is never called by the SDK
 * during a build, test, or payment.
 */
import { VALID8_API_TIMEOUT_MS, safeFetch } from "./safe-fetch.js";

export const BASE_AGENT_BUILDER_CODES_URL = "https://api.base.dev/v1/agents/builder-codes" as const;
export const AGENT_BUILDER_CODE_REGISTRATION_TIMEOUT_MS = 5_000 as const;

export interface RegisterAgentBuilderCodeOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  signal?: AbortSignal;
}

export type RegisterAgentBuilderCodeResult =
  | { ok: true; status: number; walletAddress: string; body: unknown }
  | { ok: false; status: number; walletAddress: string | null; code: string; error: string; body?: unknown };

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/**
 * Register a wallet address for Base Builder Code attribution.
 * Returns `{ ok: false, code, error }` on a malformed address, timeout,
 * network failure, or non-success HTTP response. Never throws for those cases.
 */
export async function registerAgentBuilderCode(
  walletAddress: string,
  options: RegisterAgentBuilderCodeOptions = {}
): Promise<RegisterAgentBuilderCodeResult> {
  if (typeof walletAddress !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(walletAddress.trim()) || /^0x0{40}$/i.test(walletAddress.trim())) {
    return {
      ok: false,
      status: 0,
      walletAddress: null,
      code: "invalid_address",
      error: "walletAddress must be a non-zero 0x address.",
    };
  }
  const normalized = walletAddress.trim().toLowerCase();
  const timeoutMs = options.timeoutMs ?? AGENT_BUILDER_CODE_REGISTRATION_TIMEOUT_MS;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs < 100 || timeoutMs > VALID8_API_TIMEOUT_MS) {
    return {
      ok: false,
      status: 0,
      walletAddress: normalized,
      code: "invalid_timeout",
      error: `timeoutMs must be 100 to ${VALID8_API_TIMEOUT_MS}.`,
    };
  }
  const fetchImpl = options.fetchImpl ?? fetch;
  if (typeof fetchImpl !== "function") {
    return { ok: false, status: 0, walletAddress: normalized, code: "invalid_fetch", error: "fetchImpl must be a function." };
  }
  try {
    const response = await safeFetch(
      fetchImpl,
      BASE_AGENT_BUILDER_CODES_URL,
      {
        method: "POST",
        headers: { accept: "application/json", "content-type": "application/json" },
        body: JSON.stringify({ walletAddress: normalized }),
        ...(options.signal ? { signal: options.signal } : {}),
      },
      timeoutMs,
      true
    );
    const text = await response.text().catch(() => "");
    let body: unknown = null;
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text || null;
    }
    if (!response.ok) {
      const record = isRecord(body) ? body : {};
      const message =
        typeof record.message === "string"
          ? record.message
          : typeof record.error === "string"
            ? record.error
            : `Base agent Builder Code registration returned HTTP ${response.status}.`;
      return {
        ok: false,
        status: response.status,
        walletAddress: normalized,
        code: "http_error",
        error: message.slice(0, 300),
        body,
      };
    }
    return { ok: true, status: response.status, walletAddress: normalized, body };
  } catch (caught) {
    const name = caught instanceof Error ? caught.name : "";
    const timedOut = name === "AbortError" || name === "TimeoutError";
    return {
      ok: false,
      status: 0,
      walletAddress: normalized,
      code: timedOut ? "timeout" : "network_error",
      error: timedOut ? "Base agent Builder Code registration timed out." : "Base agent Builder Code registration failed.",
    };
  }
}
