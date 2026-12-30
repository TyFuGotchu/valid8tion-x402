import { PRECHECK_EXTENSION_KEY, createPrecheckGate, type PrecheckGateDecision, type PrecheckGateOptions, type PrecheckHookContext } from "./precheck-gate.js";
import { decodeBase64Json } from "./receipt.js";

/**
 * Express and Hono middleware for the offline receipt-first precheck gate.
 * No framework package is imported. Pass options.getContext to supply the
 * verifier context directly, or rely on the x402 PaymentPayload body/header.
 */

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function headerValue(source: unknown, name: string): string | null {
  if (!isRecord(source)) return null;
  const headers =
    source.headers && typeof source.headers === "object" && !(source.headers instanceof Headers)
      ? (source.headers as Record<string, unknown>)
      : source.headers instanceof Headers
        ? null
        : source;
  if (headers) {
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === name.toLowerCase() && typeof value === "string") return value;
    }
  }
  const raw = source.headers;
  if (raw instanceof Headers) return raw.get(name);
  if (isRecord(raw) && typeof raw.get === "function") {
    try {
      const value = (raw.get as (key: string) => unknown).call(raw, name);
      return typeof value === "string" ? value : null;
    } catch {
      return null;
    }
  }
  if (typeof source.get === "function") {
    try {
      const value = (source.get as (key: string) => unknown).call(source, name);
      return typeof value === "string" ? value : null;
    } catch {
      return null;
    }
  }
  return null;
}

function parseHeaderJson(raw: string | null): unknown {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    try {
      return decodeBase64Json(raw);
    } catch {
      return null;
    }
  }
}

function readRequestHeader(request: unknown, name: string): string | null {
  if (!isRecord(request)) return null;
  const req = isRecord(request.req) ? request.req : request;
  return headerValue(req, name) ?? headerValue(request, name);
}

function deriveRequestUrl(request: unknown): string | null {
  if (!isRecord(request)) return null;
  const direct =
    (typeof request.requestedUrl === "string" && request.requestedUrl.trim()) ||
    (typeof request.url === "string" && request.url.trim()) ||
    (typeof request.originalUrl === "string" && request.originalUrl.trim()) ||
    null;
  if (direct) {
    if (/^https?:\/\//i.test(direct)) return direct;
    const req = isRecord(request.req) ? request.req : request;
    const host =
      headerValue(req, "host") ??
      headerValue(req, "x-forwarded-host") ??
      (typeof request.get === "function"
        ? (() => {
            try {
              const value = (request.get as (name: string) => unknown).call(request, "host");
              return typeof value === "string" ? value : null;
            } catch {
              return null;
            }
          })()
        : null);
    const protocol =
      (typeof request.protocol === "string" && request.protocol) ||
      (headerValue(req, "x-forwarded-proto") || "https");
    if (host) return `${protocol}://${host}${direct.startsWith("/") ? "" : "/"}${direct}`;
    return direct;
  }
  return null;
}

export interface PrecheckMiddlewareOptions extends PrecheckGateOptions {
  /** Optional requirements passed to the gate when the request has none. */
  requirements?: unknown;
  /** Build the gate context from the request. Defaults to x402 body/header extraction. */
  getContext?: (request: unknown) => PrecheckHookContext | Promise<PrecheckHookContext>;
  /** Response status for a blocked request. Defaults to 402. */
  statusCode?: number;
  /** Called for every blocked request before the response is written. */
  onBlocked?: (decision: PrecheckGateDecision, request: unknown) => void;
  /** Maximum accepted x402 header length in bytes. Defaults to 65536. */
  maxHeaderBytes?: number;
  /** Maximum accepted request body size in bytes. Defaults to 1048576. */
  maxBodyBytes?: number;
}

const DEFAULT_MAX_HEADER_BYTES = 65_536;
const DEFAULT_MAX_BODY_BYTES = 1_048_576;

function positiveLimit(value: unknown, fallback: number): number {
  return typeof value === "number" && Number.isFinite(value) && value > 0
    ? Math.min(16 * 1024 * 1024, Math.floor(value))
    : fallback;
}

function normalizeStatusCode(value: unknown): number {
  return typeof value === "number" && Number.isInteger(value) && value >= 400 && value <= 599
    ? value
    : 402;
}

function limitError(options: PrecheckMiddlewareOptions, error: string): PrecheckGateDecision {
  let shadow = false;
  try {
    shadow = options.mode === "shadow";
  } catch {
    shadow = false;
  }
  return {
    mode: shadow ? "shadow" : "enforce",
    allowed: shadow,
    blocked: !shadow,
    code: "GATE_ERROR",
    reason: "GATE_ERROR",
    issuer: null,
    keyThumbprint: null,
    verifier: null,
    error,
  };
}

function checkRequestLimits(
  request: unknown,
  options: PrecheckMiddlewareOptions
): PrecheckGateDecision | null {
  try {
    const maxHeader = positiveLimit(options.maxHeaderBytes, DEFAULT_MAX_HEADER_BYTES);
    const maxBody = positiveLimit(options.maxBodyBytes, DEFAULT_MAX_BODY_BYTES);
    for (const name of ["x-payment", "payment-signature", "x-precheck-receipt"]) {
      const raw = readRequestHeader(request, name);
      if (raw && Buffer.byteLength(raw, "utf8") > maxHeader) {
        return limitError(options, "request header too large");
      }
    }
    const contentLength = readRequestHeader(request, "content-length");
    if (contentLength !== null && /^\s*\d+\s*$/.test(contentLength)) {
      if (Number(contentLength) > maxBody) {
        return limitError(options, "request body too large");
      }
    }
  } catch {
    return limitError(options, "request could not be read");
  }
  return null;
}

async function defaultContext(request: unknown, options: PrecheckMiddlewareOptions): Promise<PrecheckHookContext> {
  const record = isRecord(request) ? request : {};
  const body = isRecord(record.body) ? record.body : {};
  const headerPayload = parseHeaderJson(
    readRequestHeader(request, "x-payment") ?? readRequestHeader(request, "payment-signature")
  );
  let paymentPayload =
    (isRecord(body.paymentPayload) && body.paymentPayload) ||
    (isRecord(record.paymentPayload) && record.paymentPayload) ||
    (isRecord(headerPayload) && headerPayload) ||
    {};
  const requirements =
    body.requirements ??
    body.paymentRequirements ??
    record.requirements ??
    record.paymentRequirements ??
    options.requirements ??
    paymentPayload.accepted;
  const receiptHeader = parseHeaderJson(readRequestHeader(request, "x-precheck-receipt"));
  if (receiptHeader !== null && !isRecord((paymentPayload as Record<string, unknown>).extensions)) {
    paymentPayload = {
      ...(paymentPayload as Record<string, unknown>),
      extensions: { [PRECHECK_EXTENSION_KEY]: { info: { receipt: receiptHeader } } },
    };
  }
  const requestedUrl =
    (typeof options.requestedUrl === "string" && options.requestedUrl) ||
    deriveRequestUrl(request) ||
    undefined;
  const context: Record<string, unknown> = {
    paymentPayload,
    requirements,
    declaredExtensions: record.declaredExtensions ?? body.declaredExtensions ?? {},
    transportContext: record.transportContext ?? body.transportContext ?? {},
  };
  if (record.phase !== undefined) context.phase = record.phase;
  if (requestedUrl) context.requestedUrl = requestedUrl;
  return context as PrecheckHookContext;
}

function blockedBody(decision: PrecheckGateDecision): Record<string, unknown> {
  return {
    error: "valid8_precheck_blocked",
    code: decision.code,
    reason: decision.reason,
    decision,
  };
}

async function evaluateRequest(
  request: unknown,
  options: PrecheckMiddlewareOptions
): Promise<PrecheckGateDecision> {
  try {
    const limited = checkRequestLimits(request, options);
    if (limited) return limited;
    const context = options.getContext
      ? await options.getContext(request)
      : await defaultContext(request, options);
    const gate = createPrecheckGate(options);
    return await gate.check(context);
  } catch (error) {
    let shadow = false;
    try {
      shadow = options.mode === "shadow";
    } catch {
      shadow = false;
    }
    return {
      mode: shadow ? "shadow" : "enforce",
      allowed: shadow,
      blocked: !shadow,
      code: "GATE_ERROR",
      reason: "GATE_ERROR",
      issuer: null,
      keyThumbprint: null,
      verifier: null,
      error: error instanceof Error ? error.message : "precheck middleware error",
    };
  }
}

export interface ExpressLikeResponse {
  status?: (code: number) => unknown;
  json?: (body: unknown) => unknown;
  send?: (body: unknown) => unknown;
  setHeader?: (name: string, value: string) => unknown;
  statusCode?: number;
  end?: () => unknown;
  [key: string]: unknown;
}

export type ExpressPrecheckMiddleware = (
  req: unknown,
  res: ExpressLikeResponse,
  next: (error?: unknown) => unknown
) => Promise<void>;

/** Express middleware for the x402 precheck gate. Calls next() only when allowed. */
export function createExpressPrecheckMiddleware(
  options: PrecheckMiddlewareOptions = {}
): ExpressPrecheckMiddleware {
  const statusCode = normalizeStatusCode(options.statusCode);
  return async (req, res, next) => {
    const decision = await evaluateRequest(req, options);
    if (decision.allowed) {
      await next();
      return;
    }
    try {
      options.onBlocked?.(decision, req);
    } catch {
      // Observer callbacks must not break the response path.
    }
    try {
      if (res && typeof res.status === "function") res.status(statusCode);
      else if (res && typeof res === "object") res.statusCode = statusCode;
      const body = blockedBody(decision);
      if (res && typeof res.json === "function") res.json(body);
      else if (res && typeof res.send === "function") res.send(body);
      else if (res && typeof res.end === "function") res.end();
    } catch {
      // A response write error must not throw from the middleware.
    }
  };
}

/** Alias for createExpressPrecheckMiddleware. */
export const expressPrecheckMiddleware = createExpressPrecheckMiddleware;
/** Alias for createExpressPrecheckMiddleware. */
export const expressReceiptVerifierMiddleware = createExpressPrecheckMiddleware;

export interface HonoLikeContext {
  req?: {
    url?: string;
    raw?: Request;
    header?: (name: string) => string | undefined;
    json?: () => Promise<unknown>;
    text?: () => Promise<string>;
  };
  header?: (name: string, value: string) => unknown;
  json?: (body: unknown, status?: number) => Response | Promise<Response>;
  body?: (body: unknown, status?: number) => Response | Promise<Response>;
  get?: (key: string) => unknown;
  set?: (key: string, value: unknown) => void;
  [key: string]: unknown;
}

export type HonoPrecheckMiddleware = (
  c: HonoLikeContext,
  next: () => Promise<void>
) => Promise<Response | void>;

function honoRequestContext(c: HonoLikeContext): Record<string, unknown> {
  const headers: Record<string, string> = {};
  const raw = c?.req?.raw;
  if (raw?.headers) {
    for (const [key, value] of raw.headers.entries()) headers[key] = value;
  }
  const url = c?.req?.url ?? raw?.url;
  return { headers, url, requestedUrl: url };
}

/** Hono middleware for the x402 precheck gate. Calls next() only when allowed. */
export function createHonoPrecheckMiddleware(
  options: PrecheckMiddlewareOptions = {}
): HonoPrecheckMiddleware {
  const statusCode = normalizeStatusCode(options.statusCode);
  return async (c, next) => {
    let request: unknown = c;
    if (options.getContext && c && typeof c === "object") {
      request = c;
    } else if (c && typeof c === "object" && typeof c.req?.json === "function") {
      const base = honoRequestContext(c);
      let tooLarge = false;
      try {
        const rawLength = c.req.raw?.headers?.get("content-length");
        const headerLength =
          rawLength ?? (typeof c.req.header === "function" ? c.req.header("content-length") : undefined);
        if (headerLength && /^\s*\d+\s*$/.test(headerLength)) {
          tooLarge = Number(headerLength) > positiveLimit(options.maxBodyBytes, DEFAULT_MAX_BODY_BYTES);
        }
      } catch {
        tooLarge = true;
      }
      if (tooLarge) {
        request = base;
      } else {
        try {
          const parsed = await c.req.json();
          request = { ...base, body: parsed };
        } catch {
          request = base;
        }
      }
    }
    const decision = await evaluateRequest(request, options);
    if (decision.allowed) {
      await next();
      return;
    }
    try {
      options.onBlocked?.(decision, c);
    } catch {
      // Observer callbacks must not break the response path.
    }
    const body = blockedBody(decision);
    try {
      if (typeof c.header === "function") c.header("content-type", "application/json");
      if (typeof c.json === "function") return await c.json(body, statusCode);
      if (typeof c.body === "function") return await c.body(JSON.stringify(body), statusCode);
    } catch {
      // Fall through to a plain Response.
    }
    return new Response(JSON.stringify(body), {
      status: statusCode,
      headers: { "content-type": "application/json" },
    });
  };
}

/** Alias for createHonoPrecheckMiddleware. */
export const honoPrecheckMiddleware = createHonoPrecheckMiddleware;
/** Alias for createHonoPrecheckMiddleware. */
export const honoReceiptVerifierMiddleware = createHonoPrecheckMiddleware;
