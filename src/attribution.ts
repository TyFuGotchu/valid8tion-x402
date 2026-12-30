/** Integrator attribution header sent on Valid8 API requests. */

export const VALID8_INTEGRATOR_HEADER = "X-Valid8-Integrator" as const;

const INTEGRATOR_PATTERN = /^[\x20-\x7e]{1,128}$/;

/** Normalize an integrator id for the `X-Valid8-Integrator` header. Returns null when invalid. */
export function normalizeIntegrator(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!INTEGRATOR_PATTERN.test(trimmed)) return null;
  return trimmed;
}

/** Header object for an integrator id. Empty when the value is absent or invalid. */
export function integratorHeaders(value: unknown): Record<string, string> {
  const normalized = normalizeIntegrator(value);
  if (!normalized) return {};
  return { [VALID8_INTEGRATOR_HEADER]: normalized };
}

/** Return a copy of headers with the `X-Valid8-Integrator` header applied. */
export function withIntegratorHeader(
  headers: Record<string, string> = {},
  value: unknown
): Record<string, string> {
  return { ...headers, ...integratorHeaders(value) };
}
