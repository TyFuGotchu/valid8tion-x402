import {
  precheckValid8Request,
  withValid8CircuitBreaker,
  type Valid8CircuitBreakerRequestOptions,
  type Valid8GuardedFetch,
  type WithValid8CircuitBreakerOptions,
} from "./client.js";

/**
 * Buyer auto-attach helpers for fetch and axios. Both default to fail-closed:
 * a blocked or unavailable Valid8 check stops the paid request.
 */

export interface AutoAttachOptions extends WithValid8CircuitBreakerOptions {
  /** Defaults to true. Set false to warn instead of blocking. */
  failClosed?: boolean;
  onWarning?: (warning: { code: string; message: string }) => void;
}

export interface AttachedValid8Fetch {
  fetch: Valid8GuardedFetch;
  restore: () => void;
  detach: () => void;
}

export interface AxiosLikeRequestConfig {
  url?: string;
  baseURL?: string;
  method?: string;
  headers?: Record<string, unknown> | { set?: (name: string, value: string) => unknown };
  [key: string]: unknown;
}

export interface AxiosLikeInstance {
  interceptors?: {
    request?: {
      use?: (
        onFulfilled?: (
          config: AxiosLikeRequestConfig
        ) => AxiosLikeRequestConfig | Promise<AxiosLikeRequestConfig>,
        onRejected?: (error: unknown) => unknown
      ) => unknown;
    };
  };
}

export interface AttachedValid8Axios<T extends AxiosLikeInstance> {
  axios: T;
  interceptorId: unknown;
  detach: () => void;
  check: (config: AxiosLikeRequestConfig) => Promise<AxiosLikeRequestConfig>;
}

function normalizeOptions(value: unknown): AutoAttachOptions {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as AutoAttachOptions)
    : {};
}

function axiosUrl(config: AxiosLikeRequestConfig): string {
  const url = typeof config.url === "string" ? config.url : "";
  const base = typeof config.baseURL === "string" ? config.baseURL : "";
  if (!base) return url;
  try {
    return new URL(url, base).toString();
  } catch {
    return `${base.replace(/\/+$/, "")}/${url.replace(/^\/+/, "")}`;
  }
}

function warningCallback(options: AutoAttachOptions): (warning: { code: string; message: string }) => void {
  const hook = options.onWarning ?? options.warn;
  return (warning) => {
    try {
      if (hook) hook(warning);
      else console.warn(`[valid8tion-x402] ${warning.code}: ${warning.message}`);
    } catch {
      // Warning callbacks must not throw into the request path.
    }
  };
}

/** Wrap a fetch implementation with the Valid8 buyer check. Fail-closed by default. */
export function createAutoAttachedFetch(
  fetchImpl: typeof fetch,
  options: AutoAttachOptions = {}
): Valid8GuardedFetch {
  if (typeof fetchImpl !== "function") {
    throw new TypeError("createAutoAttachedFetch requires a fetch function.");
  }
  const safeOptions = normalizeOptions(options);
  return withValid8CircuitBreaker(fetchImpl, {
    ...safeOptions,
    failClosed: safeOptions.failClosed ?? true,
  });
}

/** Attach the Valid8 guard to the global fetch, or another fetch implementation. */
export function attachValid8Fetch(
  optionsOrFetch: AutoAttachOptions | typeof fetch = {},
  maybeOptions: AutoAttachOptions = {}
): AttachedValid8Fetch {
  const isFetch = typeof optionsOrFetch === "function";
  const options = normalizeOptions(isFetch ? maybeOptions : optionsOrFetch);
  const original = isFetch ? optionsOrFetch : globalThis.fetch;
  if (typeof original !== "function") {
    throw new Error("attachValid8Fetch requires a fetch implementation.");
  }
  const guarded = createAutoAttachedFetch(original, options);
  let active = true;
  const restore = () => {
    if (!active) return;
    if (!isFetch && globalThis.fetch === guarded) {
      globalThis.fetch = original;
    }
    active = false;
  };
  if (!isFetch) {
    try {
      globalThis.fetch = guarded as unknown as typeof fetch;
    } catch {
      // A read-only global fetch still returns the guarded implementation.
    }
  }
  return { fetch: guarded, restore, detach: restore };
}

/** Alias for attachValid8Fetch. */
export const autoAttachValid8Fetch = attachValid8Fetch;

/** Alias used by the buyer integrations. */
export const attachValid8ToFetch = attachValid8Fetch;

/**
 * Attach a Valid8 request interceptor to an axios instance. Default fail-closed:
 * blocked, unresolved or unavailable checks reject the request with
 * Valid8CircuitBreakerError. Returns the interceptor id and detach helper.
 */
export function attachValid8Axios<T extends AxiosLikeInstance>(
  axios: T,
  options: AutoAttachOptions = {}
): AttachedValid8Axios<T> {
  if (!axios || typeof axios !== "object" || !axios.interceptors?.request?.use) {
    throw new TypeError("attachValid8Axios requires an axios instance with interceptors.request.use.");
  }
  const requestInterceptors = axios.interceptors.request;
  const safeOptions = normalizeOptions(options);
  const failClosed = safeOptions.failClosed ?? true;
  const warn = warningCallback(safeOptions);
  const check = async (config: AxiosLikeRequestConfig): Promise<AxiosLikeRequestConfig> => {
    const requestOptions: Valid8CircuitBreakerRequestOptions = {};
    try {
      const target = axiosUrl(config ?? {});
      await precheckValid8Request(target, { ...safeOptions, failClosed, onWarning: warn }, requestOptions);
    } catch (error) {
      if (failClosed) throw error;
      warn({
        code: error instanceof Error && "code" in error ? String((error as any).code) : "health_unavailable",
        message: error instanceof Error ? error.message : "Valid8 check failed.",
      });
    }
    return config;
  };
  const interceptorId = requestInterceptors.use!(check);
  let detached = false;
  const detach = () => {
    if (detached) return;
    detached = true;
    const eject = (requestInterceptors as { eject?: (id: unknown) => void }).eject;
    try {
      if (typeof eject === "function") eject.call(requestInterceptors, interceptorId);
    } catch {
      // Ejecting a removed interceptor is harmless.
    }
  };
  return { axios, interceptorId, detach, check };
}

/** Alias for attachValid8Axios. */
export const autoAttachValid8Axios = attachValid8Axios;
