import {
  policyFromBody,
  verifyReceiptFirstV2,
  verifyReceiptFirstV2PreSettlement,
  type ReceiptFirstV2Jwks,
  type ReceiptFirstV2Receipt,
  type ReceiptFirstV2ResultCode,
  type ReceiptFirstV2VerificationResult,
  type ReceiptFirstV2VerificationInput,
} from "./receipt-first-v2.js";

/**
 * Pre-settlement gate for the x402 `precheck` extension (Mode 1 receipt-first).
 *
 * The gate reads a hook context (x402 resource-server VerifyContext / SettleContext or the
 * facilitator hook context shape), extracts the receipt, accepted terms, authorization,
 * requested URL and clock, and runs `verifyReceiptFirstV2` offline. It never mutates its
 * inputs, never logs by default, and never performs network I/O or onchain writes.
 *
 * Hook contract:
 * - Every hook resolves; it never throws.
 * - `shadow` mode always allows and reports the decision through `onDecision`.
 * - `enforce` mode allows only a `BOUND` verifier result and aborts with the result code.
 * - An internal error or invalid configuration aborts with `GATE_ERROR` in enforce mode
 *   and allows with `GATE_ERROR` in shadow mode.
 */

export const PRECHECK_EXTENSION_KEY = "precheck" as const;

export type PrecheckGateMode = "enforce" | "shadow";

export const PRECHECK_GATE_REASONS = [
  "GATE_ERROR",
  "MISSING_RECEIPT",
  "MISSING_URL",
  "UNSUPPORTED_VERSION",
  "PERMIT2_UNSUPPORTED",
  "SPOOFED_PERMIT2",
] as const;

export type PrecheckGateReason = (typeof PRECHECK_GATE_REASONS)[number];

export type PrecheckGateCode = ReceiptFirstV2ResultCode | PrecheckGateReason;

export interface PrecheckHookContext {
  paymentPayload?: unknown;
  requirements?: unknown;
  paymentRequirements?: unknown;
  declaredExtensions?: unknown;
  phase?: unknown;
  transportContext?: unknown;
  requestedUrl?: unknown;
  url?: unknown;
  resource?: unknown;
  paymentRequired?: unknown;
  paymentRequiredResponse?: unknown;
  extensions?: unknown;
  payload?: unknown;
}

export interface PrecheckHookAbort {
  abort: true;
  reason: string;
  message: string;
}

export type PrecheckHookFn = (
  context: PrecheckHookContext
) => Promise<void | PrecheckHookAbort>;

export interface PrecheckGateDecision {
  mode: PrecheckGateMode;
  /** True when the hook allows the action: always true in shadow mode, only BOUND in enforce mode. */
  allowed: boolean;
  /** True when an enforce hook aborts. */
  blocked: boolean;
  code: PrecheckGateCode;
  reason: PrecheckGateCode;
  hook?: "onBeforeVerify" | "onBeforeSettle";
  phase?: string | null;
  issuer: string | null;
  keyThumbprint: string | null;
  verifier: ReceiptFirstV2VerificationResult | null;
  error?: string;
}

export interface PrecheckGateOptions {
  /** Defaults to "enforce". */
  mode?: PrecheckGateMode;
  /** Static issuer JWKS or a resolver. No fetch is made by the gate. */
  jwks?:
    | ReceiptFirstV2Jwks
    | null
    | ((
        issuer: string | null,
        context: PrecheckHookContext
      ) => ReceiptFirstV2Jwks | null | Promise<ReceiptFirstV2Jwks | null>);
  /** Policy object whose JCS digest must equal intentBinding.policyVersion. */
  policyObject?: unknown;
  /** Alias for policyObject. */
  policy?: unknown;
  /** Text of a fetched 200 policy response; parsed with policyFromBody() and used as policyObject. */
  policyBody?: unknown;
  /** Optional policy resolver. A throw or rejection reports POLICY_UNAVAILABLE. */
  resolvePolicy?: (
    context: PrecheckHookContext
  ) => unknown | Promise<unknown>;
  publicSuffixes?: readonly string[] | null;
  acceptedKeys?: readonly string[] | null;
  /** Clock in Unix seconds. Defaults to Math.floor(Date.now() / 1000). */
  now?: () => number;
  /** Alias for now. */
  clock?: () => number;
  /** Explicit opt-in pre-settlement allowance in seconds when the clock is before receipt.checkedAt. Defaults to 0 (no allowance). */
  clockSkewSeconds?: number;
  /** Authoritative requested URL, or a resolver. */
  requestedUrl?:
    | string
    | null
    | ((
        context: PrecheckHookContext
      ) => string | null | undefined | Promise<string | null | undefined>);
  /** Alias resolver for requestedUrl. */
  getRequestedUrl?: (
    context: PrecheckHookContext
  ) => string | null | undefined | Promise<string | null | undefined>;
  /** Additional alias for the authoritative requested URL. */
  expectedUrl?: string | ((context: PrecheckHookContext) => string | null | undefined);
  /** Called for every decision. Errors thrown by this callback are ignored. */
  onDecision?: (decision: PrecheckGateDecision) => void;
}

export interface PrecheckGate {
  mode: PrecheckGateMode;
  onBeforeVerify: PrecheckHookFn;
  onBeforeSettle: PrecheckHookFn;
  check: (context: PrecheckHookContext) => Promise<PrecheckGateDecision>;
}

export interface PrecheckGateServerLike {
  onBeforeVerify?: (hook: PrecheckHookFn) => unknown;
  onBeforeSettle?: (hook: PrecheckHookFn) => unknown;
}

export interface PrecheckFacilitatorLike extends PrecheckGateServerLike {
  registerExtension?: (extension: { key: string }) => unknown;
}

export type PrecheckExtensionValidationResult =
  | { valid: true }
  | {
      valid: false;
      invalidReason: "missing_receipt" | "invalid_receipt";
      extensionKey: typeof PRECHECK_EXTENSION_KEY;
    };

const PRECHECK_GATE_OPTION_KEYS = [
  "mode",
  "jwks",
  "policyObject",
  "policy",
  "policyBody",
  "resolvePolicy",
  "publicSuffixes",
  "acceptedKeys",
  "now",
  "clock",
  "clockSkewSeconds",
  "requestedUrl",
  "getRequestedUrl",
  "expectedUrl",
  "onDecision",
] as const;

interface OptionSnapshot {
  values: Record<string, unknown>;
  error: string | null;
}

/** Read each known option once, safely. A throwing getter, proxy trap or revoked proxy is a config error. */
function snapshotOptions(options: unknown): OptionSnapshot {
  const values: Record<string, unknown> = {};
  if (options === undefined) return { values, error: null };
  let recordOk = false;
  try {
    recordOk = Boolean(options) && typeof options === "object" && !Array.isArray(options);
  } catch {
    recordOk = false;
  }
  if (!recordOk) return { values, error: "options must be an object" };
  let error: string | null = null;
  for (const key of PRECHECK_GATE_OPTION_KEYS) {
    try {
      if (Object.prototype.hasOwnProperty.call(options, key)) {
        values[key] = (options as Record<string, unknown>)[key];
      }
    } catch {
      if (error === null) error = "options could not be read";
    }
  }
  return { values, error };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function hasOwn(record: unknown, key: string): boolean {
  return isRecord(record) && Object.prototype.hasOwnProperty.call(record, key);
}

function own(record: unknown, key: string): unknown {
  return hasOwn(record, key) ? (record as Record<string, unknown>)[key] : undefined;
}

function readString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function isFiniteInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && Number.isInteger(value);
}

/** Own precheck extension value from an x402 extensions object, or null. Never throws. */
export function getPrecheckExtension(extensions: unknown): unknown {
  try {
    const value = own(extensions, PRECHECK_EXTENSION_KEY);
    return value === undefined ? null : value;
  } catch {
    return null;
  }
}

function extractPrecheckReceiptStrict(extensions: unknown): unknown {
  const precheckValue = own(extensions, PRECHECK_EXTENSION_KEY);
  const precheck = precheckValue === undefined ? null : precheckValue;
  if (!isRecord(precheck)) return null;
  const info = own(precheck, "info");
  if (isRecord(info)) {
    const receipt = own(info, "receipt");
    if (receipt !== undefined && receipt !== null) return receipt;
    return null;
  }
  const receipt = own(precheck, "receipt");
  if (receipt !== undefined && receipt !== null) return receipt;
  if (
    hasOwn(precheck, "version") ||
    hasOwn(precheck, "mode") ||
    hasOwn(precheck, "signature")
  ) {
    return precheck;
  }
  return null;
}

/**
 * Read a precheck receipt from either supported extension shape:
 * - envelope: `extensions.precheck.info.receipt`
 * - bare:     `extensions.precheck.receipt`
 * A bare receipt object is also accepted at `extensions.precheck` itself.
 * A declaration without a receipt returns null. Never throws.
 */
export function extractPrecheckReceipt(extensions: unknown): unknown {
  try {
    return extractPrecheckReceiptStrict(extensions);
  } catch {
    return null;
  }
}

/**
 * Shape check for the precheck extension on a PaymentRequired / PaymentPayload pair.
 * Both the envelope and bare receipt shapes pass. An echoed declaration without a
 * receipt fails closed. This helper does not verify the receipt signature; use the gate
 * or `verifyReceiptFirstV2` for that.
 */
export function validateExtensions(
  _paymentRequired: unknown,
  paymentPayload: unknown
): PrecheckExtensionValidationResult {
  try {
    const extensions = own(paymentPayload, "extensions");
    if (!isRecord(extensions) || !hasOwn(extensions, PRECHECK_EXTENSION_KEY)) {
      return { valid: true };
    }
    const receipt = extractPrecheckReceiptStrict(extensions);
    if (receipt === null || receipt === undefined) {
      return {
        valid: false,
        invalidReason: "missing_receipt",
        extensionKey: PRECHECK_EXTENSION_KEY,
      };
    }
    if (!isRecord(receipt)) {
      return {
        valid: false,
        invalidReason: "invalid_receipt",
        extensionKey: PRECHECK_EXTENSION_KEY,
      };
    }
    return { valid: true };
  } catch {
    return {
      valid: false,
      invalidReason: "invalid_receipt",
      extensionKey: PRECHECK_EXTENSION_KEY,
    };
  }
}

/** Alias for callers that use the shorter helper name. */
export const validatePrecheckExtensions = validateExtensions;

/** Alias used when reading a receipt from a PaymentPayload. */
export const getPrecheckReceipt = extractPrecheckReceipt;

function configErrorFor(options: unknown): string | null {
  if (!isRecord(options)) return "options must be an object";
  if (
    options.mode !== undefined &&
    options.mode !== "enforce" &&
    options.mode !== "shadow"
  ) {
    return "mode must be enforce or shadow";
  }
  if (options.now !== undefined && typeof options.now !== "function") {
    return "now must be a function";
  }
  if (options.clock !== undefined && typeof options.clock !== "function") {
    return "clock must be a function";
  }
  if (
    options.clockSkewSeconds !== undefined &&
    (typeof options.clockSkewSeconds !== "number" ||
      !Number.isFinite(options.clockSkewSeconds) ||
      options.clockSkewSeconds < 0)
  ) {
    return "clockSkewSeconds must be a non-negative finite number";
  }
  if (options.onDecision !== undefined && typeof options.onDecision !== "function") {
    return "onDecision must be a function";
  }
  if (options.resolvePolicy !== undefined && typeof options.resolvePolicy !== "function") {
    return "resolvePolicy must be a function";
  }
  if (
    options.requestedUrl !== undefined &&
    options.requestedUrl !== null &&
    typeof options.requestedUrl !== "string" &&
    typeof options.requestedUrl !== "function"
  ) {
    return "requestedUrl must be a string, null or function";
  }
  if (
    options.getRequestedUrl !== undefined &&
    typeof options.getRequestedUrl !== "function"
  ) {
    return "getRequestedUrl must be a function";
  }
  if (
    options.expectedUrl !== undefined &&
    typeof options.expectedUrl !== "string" &&
    typeof options.expectedUrl !== "function"
  ) {
    return "expectedUrl must be a string or function";
  }
  if (
    options.acceptedKeys !== undefined &&
    options.acceptedKeys !== null &&
    (!Array.isArray(options.acceptedKeys) ||
      options.acceptedKeys.some((key) => typeof key !== "string"))
  ) {
    return "acceptedKeys must be an array of strings or null";
  }
  if (
    options.publicSuffixes !== undefined &&
    options.publicSuffixes !== null &&
    (!Array.isArray(options.publicSuffixes) ||
      options.publicSuffixes.some((suffix) => typeof suffix !== "string"))
  ) {
    return "publicSuffixes must be an array of strings or null";
  }
  if (
    options.jwks !== undefined &&
    options.jwks !== null &&
    typeof options.jwks !== "function" &&
    !isRecord(options.jwks)
  ) {
    return "jwks must be an object, null or function";
  }
  return null;
}

function readUrlFromRecord(record: unknown): string | null {
  if (typeof record === "string") return readString(record);
  if (!isRecord(record)) return null;
  const direct = readString(own(record, "url"));
  if (direct) return direct;
  const resource = own(record, "resource");
  if (typeof resource === "string") return readString(resource);
  if (isRecord(resource)) {
    const nested = readString(own(resource, "url"));
    if (nested) return nested;
  }
  const request = own(record, "request");
  if (isRecord(request)) {
    const nested = readString(own(request, "url"));
    if (nested) return nested;
  }
  return null;
}

function readContextUrl(context: unknown): string | null {
  if (!isRecord(context)) return null;
  const direct = readString(own(context, "requestedUrl")) ?? readString(own(context, "url"));
  if (direct) return direct;
  const candidates = [
    own(context, "resource"),
    own(context, "paymentRequired"),
    own(context, "paymentRequiredResponse"),
    own(context, "transportContext"),
  ];
  for (const candidate of candidates) {
    const url = readUrlFromRecord(candidate);
    if (url) return url;
    if (isRecord(candidate)) {
      const response = own(candidate, "response");
      const responseUrl = readUrlFromRecord(response);
      if (responseUrl) return responseUrl;
      const nestedResource = own(candidate, "resource");
      const nestedUrl = readUrlFromRecord(nestedResource);
      if (nestedUrl) return nestedUrl;
    }
  }
  return null;
}

function readRequirementsUrl(requirements: unknown): string | null {
  if (!isRecord(requirements)) return null;
  return (
    readString(own(requirements, "resource")) ??
    readString(own(requirements, "resourceUrl")) ??
    readString(own(requirements, "url")) ??
    readUrlFromRecord(own(requirements, "resource"))
  );
}

function readPayloadUrl(paymentPayload: unknown): string | null {
  if (!isRecord(paymentPayload)) return null;
  const resource = own(paymentPayload, "resource");
  if (typeof resource === "string") return readString(resource);
  if (isRecord(resource)) return readString(own(resource, "url"));
  return null;
}

function hasPermit2Marker(record: unknown): boolean {
  if (!isRecord(record)) return false;
  const keys = ["assetTransferMethod", "paymentFlow", "scheme"];
  for (const key of keys) {
    const value = own(record, key);
    if (typeof value === "string" && value.toLowerCase() === "permit2") return true;
  }
  return false;
}

function normalizeHookName(
  hook: "onBeforeVerify" | "onBeforeSettle" | undefined
): "onBeforeVerify" | "onBeforeSettle" | undefined {
  return hook;
}

interface EvaluatedContext {
  receipt: unknown;
  accepted: unknown;
  authorization: unknown;
  paymentPayload: unknown;
  requirements: unknown;
  requestedUrl: string;
  phase: string | null;
}

async function extractContext(
  context: PrecheckHookContext,
  options: PrecheckGateOptions
): Promise<{ ok: true; value: EvaluatedContext } | { ok: false; code: PrecheckGateCode }> {
  const root = isRecord(context) ? context : {};
  let paymentPayload = own(root, "paymentPayload");
  if (!isRecord(paymentPayload)) {
    const legacy = own(root, "payload");
    if (isRecord(legacy)) {
      if (
        hasOwn(legacy, "payload") ||
        hasOwn(legacy, "accepted") ||
        hasOwn(legacy, "extensions") ||
        hasOwn(legacy, "x402Version") ||
        hasOwn(legacy, "resource")
      ) {
        paymentPayload = legacy;
      } else if (hasOwn(legacy, "authorization")) {
        paymentPayload = { payload: legacy, accepted: own(root, "requirements") };
      }
    }
  }
  if (!isRecord(paymentPayload)) paymentPayload = {};
  const payloadRecord = paymentPayload as Record<string, unknown>;

  let requirements = own(root, "requirements");
  if (!isRecord(requirements)) requirements = own(root, "paymentRequirements");
  if (!isRecord(requirements)) requirements = {};

  const version = own(payloadRecord, "x402Version");
  if (version !== undefined && version !== 2) {
    return { ok: false, code: "UNSUPPORTED_VERSION" };
  }

  let accepted = own(payloadRecord, "accepted");
  if (!isRecord(accepted)) {
    const accepts = own(requirements, "accepts");
    if (Array.isArray(accepts) && isRecord(accepts[0])) accepted = accepts[0];
    else accepted = requirements;
  }

  const inner = own(payloadRecord, "payload");
  const innerRecord = isRecord(inner) ? inner : {};
  let authorization = own(innerRecord, "authorization");
  if (authorization === undefined) authorization = own(payloadRecord, "authorization");
  if (authorization === undefined) authorization = {};

  if (
    hasPermit2Marker(requirements) ||
    hasPermit2Marker(own(requirements, "extra")) ||
    hasPermit2Marker(accepted) ||
    hasPermit2Marker(own(accepted, "extra"))
  ) {
    return { ok: false, code: "PERMIT2_UNSUPPORTED" };
  }
  if (
    hasOwn(innerRecord, "permit2Authorization") ||
    hasOwn(payloadRecord, "permit2Authorization") ||
    hasOwn(root, "permit2Authorization")
  ) {
    return { ok: false, code: "SPOOFED_PERMIT2" };
  }

  let extensions = own(payloadRecord, "extensions");
  if (!isRecord(extensions)) extensions = own(root, "extensions");
  const receipt = extractPrecheckReceiptStrict(extensions);
  if (receipt === null || receipt === undefined) {
    return { ok: false, code: "MISSING_RECEIPT" };
  }

  let requestedUrl: string | null = null;
  let payloadUrl = readPayloadUrl(payloadRecord);

  const requestedOption = options.requestedUrl;
  let authoritative: string | null = null;
  if (typeof requestedOption === "function") {
    const resolved = await requestedOption(context);
    authoritative = readString(resolved);
  } else if (typeof requestedOption === "string") {
    authoritative = readString(requestedOption);
  }
  if (!authoritative && typeof options.getRequestedUrl === "function") {
    authoritative = readString(await options.getRequestedUrl(context));
  }
  if (!authoritative && options.expectedUrl !== undefined) {
    authoritative =
      typeof options.expectedUrl === "function"
        ? readString(await options.expectedUrl(context))
        : readString(options.expectedUrl);
  }
  if (!authoritative) authoritative = readContextUrl(root);
  if (!authoritative) authoritative = readRequirementsUrl(requirements);

  if (authoritative) {
    if (payloadUrl && payloadUrl !== authoritative) {
      return { ok: false, code: "RESOURCE_MISMATCH" };
    }
    requestedUrl = authoritative;
  } else if (payloadUrl) {
    requestedUrl = payloadUrl;
  }
  if (!requestedUrl) return { ok: false, code: "MISSING_URL" };

  const phaseValue = own(root, "phase");
  const phase = typeof phaseValue === "string" ? phaseValue : null;

  return {
    ok: true,
    value: {
      receipt,
      accepted,
      authorization,
      paymentPayload,
      requirements,
      requestedUrl,
      phase,
    },
  };
}

function makeDecision(
  mode: PrecheckGateMode,
  code: PrecheckGateCode,
  extras: Partial<PrecheckGateDecision> = {}
): PrecheckGateDecision {
  const verifier = extras.verifier ?? null;
  const passed = code === "BOUND";
  const allowed = mode === "shadow" ? true : passed;
  return {
    mode,
    allowed,
    blocked: mode === "enforce" && !passed,
    code,
    reason: code,
    issuer: extras.issuer ?? null,
    keyThumbprint: extras.keyThumbprint ?? null,
    verifier,
    ...(extras.hook ? { hook: extras.hook } : {}),
    ...(extras.phase !== undefined ? { phase: extras.phase } : {}),
    ...(extras.error ? { error: extras.error } : {}),
  };
}

/**
 * Create an offline precheck gate. Configuration errors do not throw at construction;
 * they produce a `GATE_ERROR` decision at hook time (abort in enforce mode, allow and
 * report in shadow mode).
 */
export function createPrecheckGate(options: PrecheckGateOptions = {}): PrecheckGate {
  const snapshot = snapshotOptions(options);
  const safeOptions: Record<string, unknown> = snapshot.values;
  let configError: string | null = snapshot.error;
  if (configError === null) {
    try {
      configError = configErrorFor(safeOptions);
    } catch {
      configError = "options could not be read";
    }
  }
  const mode: PrecheckGateMode = safeOptions.mode === "shadow" ? "shadow" : "enforce";
  const clockSkew =
    typeof safeOptions.clockSkewSeconds === "number" &&
    Number.isFinite(safeOptions.clockSkewSeconds) &&
    safeOptions.clockSkewSeconds >= 0
      ? safeOptions.clockSkewSeconds
      : 0;

  function notify(decision: PrecheckGateDecision): void {
    try {
      if (typeof safeOptions.onDecision === "function") safeOptions.onDecision(decision);
    } catch {
      // Telemetry callbacks must never interrupt or throw from a hook.
    }
  }

  async function evaluate(
    context: PrecheckHookContext,
    hookName?: "onBeforeVerify" | "onBeforeSettle"
  ): Promise<PrecheckGateDecision> {
    let fallbackPhase: string | null = null;
    try {
      if (configError) {
        const decision = makeDecision(mode, "GATE_ERROR", {
          hook: hookName,
          error: `Invalid configuration: ${configError}`,
        });
        notify(decision);
        return decision;
      }
      const contextRecord = isRecord(context) ? context : {};
      const phaseValue = own(contextRecord, "phase");
      fallbackPhase = typeof phaseValue === "string" ? phaseValue : null;

      const extracted = await extractContext(contextRecord, safeOptions as PrecheckGateOptions);
      if (!extracted.ok) {
        const decision = makeDecision(mode, extracted.code, {
          hook: hookName,
          phase: fallbackPhase,
        });
        notify(decision);
        return decision;
      }
      const facts = extracted.value;

      const nowFn =
        typeof safeOptions.now === "function"
          ? safeOptions.now
          : typeof safeOptions.clock === "function"
            ? safeOptions.clock
            : () => Math.floor(Date.now() / 1000);
      const now = nowFn();
      if (
        typeof now !== "number" ||
        Number.isNaN(now) ||
        (Number.isFinite(now) && now < 0)
      ) {
        const decision = makeDecision(mode, "GATE_ERROR", {
          hook: hookName,
          phase: facts.phase,
          error: "Invalid clock value",
        });
        notify(decision);
        return decision;
      }

      const preSettlementClock = !Number.isFinite(now);
      let settledAt = now;
      const receipt = facts.receipt;
      if (!preSettlementClock && isRecord(receipt)) {
        const checkedAt = own(receipt, "checkedAt");
        const expiry = own(receipt, "expiry");
        if (
          isFiniteInteger(checkedAt) &&
          isFiniteInteger(expiry) &&
          now < checkedAt &&
          checkedAt - now <= clockSkew
        ) {
          // Pre-settlement rule: the check may run slightly before the receipt's checkedAt.
          settledAt = checkedAt;
        }
      }

      let policyObject: unknown;
      let policyResolverFailed = false;
      if (hasOwn(safeOptions, "policyBody") && typeof safeOptions.policyBody === "string") {
        policyObject = policyFromBody(safeOptions.policyBody);
      } else if (hasOwn(safeOptions, "policyObject")) policyObject = safeOptions.policyObject;
      else if (hasOwn(safeOptions, "policy")) policyObject = safeOptions.policy;
      else if (typeof safeOptions.resolvePolicy === "function") {
        try {
          policyObject = await (
            safeOptions.resolvePolicy as (
              context: PrecheckHookContext
            ) => unknown | Promise<unknown>
          )(contextRecord);
        } catch {
          policyResolverFailed = true;
          policyObject = null;
        }
      } else {
        policyObject = null;
      }
      if (policyResolverFailed) {
        const decision = makeDecision(mode, "POLICY_UNAVAILABLE", {
          hook: hookName,
          phase: facts.phase,
        });
        notify(decision);
        return decision;
      }
      if (typeof policyObject === "function") {
        policyObject = await (policyObject as (context: PrecheckHookContext) => unknown)(
          contextRecord
        );
      }

      let jwks: unknown;
      if (hasOwn(safeOptions, "jwks")) jwks = safeOptions.jwks;
      else jwks = null;
      if (typeof jwks === "function") {
        const receiptRecord = isRecord(receipt) ? receipt : {};
        const issuer = readString(own(receiptRecord, "issuer"));
        jwks = await (
          jwks as (
            issuer: string | null,
            context: PrecheckHookContext
          ) => ReceiptFirstV2Jwks | null | Promise<ReceiptFirstV2Jwks | null>
        )(issuer, contextRecord);
      }

      let acceptedKeys: string[] | null | undefined;
      if (hasOwn(safeOptions, "acceptedKeys")) {
        const rawKeys = safeOptions.acceptedKeys;
        acceptedKeys = rawKeys === null ? null : (rawKeys as string[]);
      }

      const commonInput = {
        receipt: receipt as ReceiptFirstV2Receipt | Record<string, unknown>,
        accepted: facts.accepted as Record<string, unknown>,
        authorization: facts.authorization as Record<string, unknown>,
        requestedUrl: facts.requestedUrl,
        jwks: (jwks ?? null) as ReceiptFirstV2Jwks | null,
        policyObject: policyObject === undefined ? null : policyObject,
        publicSuffixes: Array.isArray(safeOptions.publicSuffixes)
          ? [...(safeOptions.publicSuffixes as string[])]
          : [],
        ...(acceptedKeys !== undefined ? { acceptedKeys } : {}),
      };
      const verifier = preSettlementClock
        ? verifyReceiptFirstV2PreSettlement({ ...commonInput, now })
        : verifyReceiptFirstV2({
            ...commonInput,
            settledAt,
          } as ReceiptFirstV2VerificationInput);

      const decision = makeDecision(mode, verifier.result, {
        hook: hookName,
        phase: facts.phase,
        issuer: verifier.issuer,
        keyThumbprint: verifier.keyThumbprint,
        verifier,
      });
      notify(decision);
      return decision;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const decision = makeDecision(mode, "GATE_ERROR", {
        hook: normalizeHookName(hookName),
        phase: fallbackPhase,
        error: message || "Precheck gate internal error",
      });
      notify(decision);
      return decision;
    }
  }

  async function runHook(
    hookName: "onBeforeVerify" | "onBeforeSettle",
    context: PrecheckHookContext
  ): Promise<void | PrecheckHookAbort> {
    let decision: PrecheckGateDecision;
    try {
      decision = await evaluate(context, hookName);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      decision = makeDecision(mode, "GATE_ERROR", {
        hook: hookName,
        error: message || "Precheck gate internal error",
      });
      notify(decision);
    }
    if (decision.blocked) {
      return {
        abort: true,
        reason: decision.code,
        message: `Valid8 precheck gate blocked the payment: ${decision.code}`,
      };
    }
    return undefined;
  }

  return {
    mode,
    onBeforeVerify: (context) => runHook("onBeforeVerify", context),
    onBeforeSettle: (context) => runHook("onBeforeSettle", context),
    check: (context) => evaluate(context),
  };
}

/**
 * Register the gate on an x402 resource server (or a compatible object): both
 * `onBeforeVerify` and `onBeforeSettle` are attached when present.
 */
export function attachPrecheckGate<T extends PrecheckGateServerLike>(
  server: T,
  options: PrecheckGateOptions = {}
): T & { precheckGate: PrecheckGate } {
  const gate = createPrecheckGate(options);
  try {
    const verifyHook = server ? (server as PrecheckGateServerLike).onBeforeVerify : undefined;
    if (typeof verifyHook === "function") verifyHook.call(server, gate.onBeforeVerify);
  } catch {
    // A throwing proxy or getter on the server must not throw from attach.
  }
  try {
    const settleHook = server ? (server as PrecheckGateServerLike).onBeforeSettle : undefined;
    if (typeof settleHook === "function") settleHook.call(server, gate.onBeforeSettle);
  } catch {
    // A throwing proxy or getter on the server must not throw from attach.
  }
  try {
    Object.assign(server as object, { precheckGate: gate });
  } catch {
    // A frozen or proxy server still gets any hooks registered through its methods.
  }
  return server as T & { precheckGate: PrecheckGate };
}

/**
 * Register the precheck extension on an x402 facilitator and attach the gate hooks.
 * A facilitator without `registerExtension` receives the hooks only. Never throws.
 */
export function attachPrecheckFacilitator<T extends PrecheckFacilitatorLike>(
  facilitator: T,
  options: PrecheckGateOptions = {}
): T & { precheckGate: PrecheckGate } {
  try {
    const register = facilitator ? (facilitator as PrecheckFacilitatorLike).registerExtension : undefined;
    if (typeof register === "function") register.call(facilitator, { key: PRECHECK_EXTENSION_KEY });
  } catch {
    // A throwing proxy or getter must not throw from attach.
  }
  return attachPrecheckGate(facilitator, options);
}
