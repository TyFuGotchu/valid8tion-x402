import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import {
  canonicalizeJcs,
  computeReceiptFirstDigest,
  computeReceiptFirstTermsHash,
  fetchPrecheckJwks,
  publicSuffixOwner,
  type PrecheckRemoteOptions,
  type ReceiptFirstV2Jwk,
  type ReceiptFirstV2Jwks,
} from "./receipt-first-v2.js";
import { safeFetch } from "./safe-fetch.js";
import { integratorHeaders } from "./attribution.js";

/**
 * Signed delivery evidence for x402 payments.
 *
 * A `valid8.delivery-evidence.v1` object records what its signer states about delivery
 * of a paid resource. It is separate from the Mode 1 receipt-first `precheck` receipt and
 * from the `Valid8tionDeliveryReceipt` EIP-712 format. It is not a settlement receipt.
 */

export const DELIVERY_EVIDENCE_SCHEMA = "valid8.delivery-evidence.v1" as const;

export const DELIVERY_EVIDENCE_CODES = [
  "BOUND",
  "MISSING_FIELD",
  "WRONG_SCHEMA",
  "NOT_CANONICAL",
  "DIGEST_MISMATCH",
  "ISSUER_NOT_ORIGIN",
  "MISSING_ALGORITHM",
  "WRONG_ALGORITHM",
  "KEY_NOT_PUBLISHED",
  "BAD_SIGNATURE",
  "SIGNING_FAILED",
  "RECEIPT_MISMATCH",
  "TERMS_MISMATCH",
  "OUTSIDE_VALIDITY",
  "ISSUER_NOT_ALLOWED",
  "ISSUER_IS_SELLER",
] as const;

export type DeliveryEvidenceCode = (typeof DELIVERY_EVIDENCE_CODES)[number];

export const DELIVERY_EVIDENCE_OUTCOMES = ["delivered", "not_delivered", "partial"] as const;
export type DeliveryEvidenceOutcome = (typeof DELIVERY_EVIDENCE_OUTCOMES)[number];

export interface DeliveryEvidence {
  schema: typeof DELIVERY_EVIDENCE_SCHEMA;
  issuer: string;
  receiptDigest: string;
  termsHash: string;
  outcome: DeliveryEvidenceOutcome | string;
  deliveredAt: number;
  checkedAt: number;
  expiry: number;
  keyId: string;
  alg: "Ed25519" | string;
  evidenceDigest?: string;
  signature: string;
  payer?: string;
  payTo?: string;
  resource?: string;
  /** Optional Commerce Payments Protocol payment identifier binding. */
  commercePaymentId?: string;
  [key: string]: unknown;
}

export interface CreateDeliveryEvidenceFields {
  schema?: string;
  issuer: string;
  receiptDigest: string;
  termsHash: string;
  outcome: string;
  deliveredAt: number;
  checkedAt: number;
  expiry: number;
  keyId: string;
  alg?: string;
  payer?: string;
  payTo?: string;
  resource?: string;
  commercePaymentId?: string;
  [key: string]: unknown;
}

export type DeliveryEvidenceSigner = (
  digest: string,
  unsigned: Record<string, unknown>
) => string | Uint8Array | Promise<string | Uint8Array>;

export interface CreateDeliveryEvidenceOptions {
  sign: DeliveryEvidenceSigner;
}

export type CreateDeliveryEvidenceResult =
  | { ok: true; evidence: DeliveryEvidence; evidenceDigest: string }
  | { ok: false; code: DeliveryEvidenceCode };

export interface VerifyDeliveryEvidenceInput {
  evidence: DeliveryEvidence | Record<string, unknown>;
  receipt: Record<string, unknown>;
  accepted: Record<string, unknown>;
  jwks: ReceiptFirstV2Jwks | null;
  acceptedKeys?: string[] | null;
}

export interface DeliveryEvidenceVerificationResult {
  result: DeliveryEvidenceCode;
  code: DeliveryEvidenceCode;
  ok: boolean;
  valid: boolean;
  issuer: string | null;
  keyThumbprint: string | null;
}

export interface VerifyDeliveryEvidenceRemoteInput {
  evidence: DeliveryEvidence | Record<string, unknown>;
  receipt: Record<string, unknown>;
  accepted: Record<string, unknown>;
  acceptedKeys?: string[] | null;
  jwks?: ReceiptFirstV2Jwks | null;
  fetch?: typeof fetch;
  timeoutMs?: number;
}

export interface DeliveryEvidenceRemoteVerificationResult
  extends DeliveryEvidenceVerificationResult {
  jwks: ReceiptFirstV2Jwks | null;
}

export interface DeliveryReportMessage {
  schema: "valid8.delivery-report.v1";
  evidence: unknown;
}

export interface RequestDeliveryEvidenceOptions {
  endpoint?: string;
  url?: string;
  message?: string;
  evidence?: unknown;
  receipt?: unknown;
  accepted?: unknown;
  fetch?: typeof fetch;
  timeoutMs?: number;
  headers?: Record<string, string>;
  /** Optional integrator id sent as X-Valid8-Integrator. */
  integrator?: string;
}

export interface RequestDeliveryEvidenceResult {
  ok: boolean;
  status: number;
  body: unknown;
  code?: string;
  error?: string;
}

const DELIVERY_REPORT_SCHEMA = "valid8.delivery-report.v1" as const;
const MAX_EVIDENCE_TIMESTAMP = 2 ** 53;
const MAX_DELIVERY_REPORT_RESPONSE_BYTES = 1_048_576;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function own(record: unknown, key: string): unknown {
  try {
    if (!isRecord(record) || !Object.prototype.hasOwnProperty.call(record, key)) return undefined;
    return (record as Record<string, unknown>)[key];
  } catch {
    return undefined;
  }
}

function hasOwn(record: unknown, key: string): boolean {
  try {
    return isRecord(record) && Object.prototype.hasOwnProperty.call(record, key);
  } catch {
    return false;
  }
}

function absent(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

/**
 * Read each property once into a plain data-property copy so a flipping getter cannot
 * present one value to the digest and another to the later checks (TOCTOU). Cycles are
 * preserved so JCS still rejects them as non-canonical.
 */
function snapshotValue(value: unknown, depth: number, seen: WeakMap<object, unknown>): unknown {
  if (value === null || typeof value !== "object") return value;
  if (depth > 64) throw new Error("too deep");
  if (seen.has(value)) return seen.get(value);
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    seen.set(value, out);
    const length = value.length;
    for (let index = 0; index < length; index += 1) out[index] = snapshotValue(value[index], depth + 1, seen);
    return out;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return value;
  const out: Record<string, unknown> = {};
  seen.set(value, out);
  for (const key of Object.keys(value)) {
    const copy = snapshotValue((value as Record<string, unknown>)[key], depth + 1, seen);
    Object.defineProperty(out, key, { value: copy, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

function snapshotRecord(value: Record<string, unknown>): Record<string, unknown> | null {
  try {
    const copy = snapshotValue(value, 0, new WeakMap());
    return isRecord(copy) ? copy : null;
  } catch {
    return null;
  }
}

function finiteWhole(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isFinite(value) &&
    Number.isInteger(value) &&
    Math.abs(value) < MAX_EVIDENCE_TIMESTAMP
  );
}

function fullMatch(pattern: RegExp, value: string): boolean {
  const match = pattern.exec(value);
  return match !== null && match[0] === value;
}

function isDeliverableOutcome(value: unknown): value is string {
  return typeof value === "string" && (DELIVERY_EVIDENCE_OUTCOMES as readonly string[]).includes(value);
}

function isIssuerOrigin(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" && parsed.origin === value;
  } catch {
    return false;
  }
}

function makeResult(
  result: DeliveryEvidenceCode,
  issuer: string | null,
  keyThumbprint: string | null
): DeliveryEvidenceVerificationResult {
  return {
    result,
    code: result,
    ok: result === "BOUND",
    valid: result === "BOUND",
    issuer,
    keyThumbprint,
  };
}

/**
 * 0x + SHA-256(JCS(evidence without signature and evidenceDigest)).
 * Throws JcsCanonicalizationError on a non-object or a value JCS cannot carry.
 */
export function computeDeliveryEvidenceDigest(evidence: Record<string, unknown>): string {
  if (!isRecord(evidence)) {
    throw new Error("A delivery evidence object is required.");
  }
  const { signature: _signature, evidenceDigest: _digest, ...unsigned } = evidence;
  return `0x${createHash("sha256").update(canonicalizeJcs(unsigned), "utf8").digest("hex")}`;
}

function unsignedEvidence(evidence: Record<string, unknown>): Record<string, unknown> {
  const { signature: _signature, evidenceDigest: _digest, ...unsigned } = evidence;
  return unsigned;
}

function digestBytes(digest: string): Buffer {
  return Buffer.from(digest.slice(2), "hex");
}

function normalizeSignature(value: unknown): string | null {
  if (typeof value === "string") {
    const lower = value.toLowerCase();
    return fullMatch(/^0x[0-9a-f]{128}$/, lower) ? lower : null;
  }
  if (value instanceof Uint8Array || Array.isArray(value)) {
    try {
      return `0x${Buffer.from(value as Uint8Array).toString("hex")}`;
    } catch {
      return null;
    }
  }
  if (isRecord(value)) {
    const nested = own(value, "signature");
    if (typeof nested === "string") return normalizeSignature(nested);
  }
  return null;
}

function validateFields(fields: unknown): { ok: true; unsigned: Record<string, unknown> } | { ok: false; code: DeliveryEvidenceCode } {
  if (!isRecord(fields)) return { ok: false, code: "MISSING_FIELD" };
  const rawSchema = own(fields, "schema");
  if (rawSchema !== undefined && rawSchema !== DELIVERY_EVIDENCE_SCHEMA) {
    return { ok: false, code: "WRONG_SCHEMA" };
  }
  const required = [
    "issuer",
    "receiptDigest",
    "termsHash",
    "outcome",
    "deliveredAt",
    "checkedAt",
    "expiry",
    "keyId",
  ] as const;
  const values: Record<string, unknown> = {};
  for (const key of required) {
    const value = own(fields, key);
    if (absent(value)) return { ok: false, code: "MISSING_FIELD" };
    values[key] = value;
  }
  if (!isIssuerOrigin(values.issuer)) return { ok: false, code: "ISSUER_NOT_ORIGIN" };
  if (
    typeof values.receiptDigest !== "string" ||
    !fullMatch(/^0x[0-9a-f]{64}$/, values.receiptDigest) ||
    typeof values.termsHash !== "string" ||
    !fullMatch(/^0x[0-9a-f]{64}$/, values.termsHash)
  ) {
    return { ok: false, code: "MISSING_FIELD" };
  }
  if (!isDeliverableOutcome(values.outcome)) return { ok: false, code: "MISSING_FIELD" };
  if (typeof values.keyId !== "string") return { ok: false, code: "MISSING_FIELD" };
  const commercePaymentId = own(fields, "commercePaymentId");
  if (commercePaymentId !== undefined && commercePaymentId !== null) {
    if (
      typeof commercePaymentId !== "string" ||
      commercePaymentId.length < 8 ||
      commercePaymentId.length > 160 ||
      !fullMatch(/^[A-Za-z0-9_.:-]+$/, commercePaymentId)
    ) {
      return { ok: false, code: "MISSING_FIELD" };
    }
  }
  if (
    !finiteWhole(values.deliveredAt) ||
    !finiteWhole(values.checkedAt) ||
    !finiteWhole(values.expiry)
  ) {
    return { ok: false, code: "MISSING_FIELD" };
  }
  if (
    !(values.checkedAt <= values.expiry) ||
    values.deliveredAt < values.checkedAt ||
    values.deliveredAt > values.expiry
  ) {
    return { ok: false, code: "OUTSIDE_VALIDITY" };
  }
  const rawAlg = own(fields, "alg");
  if (rawAlg !== undefined && rawAlg !== null && rawAlg !== "" && rawAlg !== "Ed25519") {
    return { ok: false, code: "WRONG_ALGORITHM" };
  }
  let unsigned: Record<string, unknown>;
  try {
    // Object rest copies every own enumerable field as a data property, including an own
    // `__proto__` key, without touching the prototype of `unsigned`.
    const { signature: _signature, evidenceDigest: _digest, ...rest } = fields as Record<string, unknown>;
    unsigned = rest;
  } catch {
    return { ok: false, code: "MISSING_FIELD" };
  }
  unsigned.schema = DELIVERY_EVIDENCE_SCHEMA;
  unsigned.alg = "Ed25519";
  try {
    canonicalizeJcs(unsigned);
  } catch {
    return { ok: false, code: "NOT_CANONICAL" };
  }
  return { ok: true, unsigned };
}

/**
 * Validate delivery evidence fields and sign them. `sign` receives the 0x-prefixed
 * SHA-256 digest string and the unsigned fields, and returns a 0x-prefixed 64-byte
 * signature (or 64 signature bytes). Never throws.
 */
export async function createDeliveryEvidence(
  fields: CreateDeliveryEvidenceFields | Record<string, unknown>,
  options: CreateDeliveryEvidenceOptions
): Promise<CreateDeliveryEvidenceResult> {
  try {
    const validated = validateFields(fields);
    if (!validated.ok) return { ok: false, code: validated.code };
    const unsigned = validated.unsigned;
    const evidenceDigest = `0x${createHash("sha256").update(canonicalizeJcs(unsigned), "utf8").digest("hex")}`;
    let signer: unknown;
    try {
      signer = options && typeof options === "object" ? options.sign : undefined;
    } catch {
      signer = undefined;
    }
    if (typeof signer !== "function") return { ok: false, code: "SIGNING_FAILED" };
    let signature: string | null;
    try {
      const signed = await (signer as DeliveryEvidenceSigner)(evidenceDigest, { ...unsigned });
      signature = normalizeSignature(signed);
    } catch {
      return { ok: false, code: "SIGNING_FAILED" };
    }
    if (signature === null) return { ok: false, code: "BAD_SIGNATURE" };
    const evidence: DeliveryEvidence = {
      ...(unsigned as DeliveryEvidence),
      schema: DELIVERY_EVIDENCE_SCHEMA,
      alg: "Ed25519",
      evidenceDigest,
      signature,
    };
    return { ok: true, evidence, evidenceDigest };
  } catch {
    return { ok: false, code: "MISSING_FIELD" };
  }
}

const EVIDENCE_CONTEXT_KEYS = ["evidence", "receipt", "accepted", "jwks"] as const;

function readEntry(input: unknown, key: string): { present: boolean; value: unknown } {
  try {
    if (!isRecord(input) || !Object.prototype.hasOwnProperty.call(input, key)) {
      return { present: false, value: undefined };
    }
    const value = (input as Record<string, unknown>)[key];
    return { present: value !== undefined, value };
  } catch {
    return { present: false, value: undefined };
  }
}

function findSigningKey(
  jwks: unknown,
  kid: unknown
): { raw: Buffer | null; thumbprint: string | null } | null {
  try {
    if (!isRecord(jwks) || !Array.isArray(jwks.keys) || typeof kid !== "string") return null;
    const matches = jwks.keys.filter(
      (candidate) => isRecord(candidate) && (candidate as Record<string, unknown>).kid === kid
    );
    if (matches.length !== 1) return null;
    const jwk = matches[0] as ReceiptFirstV2Jwk;
    if (
      jwk.kty !== "OKP" ||
      jwk.crv !== "Ed25519" ||
      typeof jwk.x !== "string" ||
      !fullMatch(/^[A-Za-z0-9_-]{43}$/, jwk.x)
    ) {
      return null;
    }
    let raw: Buffer | null = null;
    let thumbprint: string | null = null;
    try {
      raw = Buffer.from(jwk.x, "base64url");
      const canonicalX = raw.toString("base64url");
      thumbprint = createHash("sha256")
        .update(canonicalizeJcs({ crv: "Ed25519", kty: "OKP", x: canonicalX }), "utf8")
        .digest("base64url");
    } catch {
      raw = null;
      thumbprint = null;
    }
    if (!raw || raw.length !== 32 || raw.toString("base64url") !== jwk.x) {
      return { raw: null, thumbprint: null };
    }
    return { raw, thumbprint };
  } catch {
    return null;
  }
}

function verifyEd25519Raw(publicKeyRaw: Buffer | null, message: Buffer, signature: Buffer): boolean {
  try {
    if (!publicKeyRaw || publicKeyRaw.length !== 32 || signature.length !== 64) return false;
    const spki = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      publicKeyRaw,
    ]);
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    return cryptoVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

function hostOfUrl(value: unknown): string {
  if (typeof value !== "string") return "";
  try {
    const parsed = new URL(value);
    let host = parsed.hostname.toLowerCase();
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
    return host.replace(/\.+$/, "");
  } catch {
    return "";
  }
}

/**
 * Verify a signed `valid8.delivery-evidence.v1` object against a Mode 1 receipt, the
 * accepted terms and the signer JWKS. Never throws. `acceptedKeys` is a buyer allowlist
 * of RFC 7638 thumbprints evaluated last; absent/null means no allowlist and [] accepts
 * nobody.
 */
export function verifyDeliveryEvidence(
  input: VerifyDeliveryEvidenceInput
): DeliveryEvidenceVerificationResult {
  let issuer: string | null = null;
  try {
    const entries: Record<string, { present: boolean; value: unknown }> = {};
    for (const key of EVIDENCE_CONTEXT_KEYS) entries[key] = readEntry(input, key);
    const evidenceRaw = entries.evidence.value;
    if (isRecord(evidenceRaw) && typeof evidenceRaw.issuer === "string") {
      issuer = evidenceRaw.issuer;
    }
    for (const key of EVIDENCE_CONTEXT_KEYS) {
      if (!entries[key].present) return makeResult("MISSING_FIELD", issuer, null);
    }
    if (!isRecord(evidenceRaw)) return makeResult("MISSING_FIELD", issuer, null);
    const evidence = snapshotRecord(evidenceRaw);
    if (!evidence) return makeResult("NOT_CANONICAL", issuer, null);
    const receiptSource = entries.receipt.value;
    const acceptedSource = entries.accepted.value;
    if (!isRecord(receiptSource) || !isRecord(acceptedSource)) {
      return makeResult("MISSING_FIELD", issuer, null);
    }
    const receiptRaw = snapshotRecord(receiptSource);
    const acceptedRaw = snapshotRecord(acceptedSource);
    if (!receiptRaw || !acceptedRaw) return makeResult("NOT_CANONICAL", issuer, null);

    const schema = own(evidence, "schema");
    if (schema !== DELIVERY_EVIDENCE_SCHEMA) {
      return makeResult("WRONG_SCHEMA", issuer, null);
    }
    const required = [
      "issuer",
      "receiptDigest",
      "termsHash",
      "outcome",
      "deliveredAt",
      "checkedAt",
      "expiry",
      "keyId",
      "signature",
      "evidenceDigest",
    ] as const;
    for (const key of required) {
      const value = own(evidence, key);
      if (absent(value)) return makeResult("MISSING_FIELD", issuer, null);
    }
    if (
      !finiteWhole(own(evidence, "deliveredAt")) ||
      !finiteWhole(own(evidence, "checkedAt")) ||
      !finiteWhole(own(evidence, "expiry"))
    ) {
      return makeResult("MISSING_FIELD", issuer, null);
    }
    if (!isDeliverableOutcome(own(evidence, "outcome"))) {
      return makeResult("MISSING_FIELD", issuer, null);
    }

    let computedDigest: string;
    let unsigned: Record<string, unknown>;
    try {
      unsigned = unsignedEvidence(evidence);
      computedDigest = `0x${createHash("sha256").update(canonicalizeJcs(unsigned), "utf8").digest("hex")}`;
    } catch {
      return makeResult("NOT_CANONICAL", issuer, null);
    }
    if (own(evidence, "evidenceDigest") !== computedDigest) {
      return makeResult("DIGEST_MISMATCH", issuer, null);
    }
    if (!isIssuerOrigin(own(evidence, "issuer"))) {
      return makeResult("ISSUER_NOT_ORIGIN", issuer, null);
    }
    if (absent(own(evidence, "alg"))) {
      return makeResult("MISSING_ALGORITHM", issuer, null);
    }
    if (own(evidence, "alg") !== "Ed25519") {
      return makeResult("WRONG_ALGORITHM", issuer, null);
    }
    const key = findSigningKey(entries.jwks.value, own(evidence, "keyId"));
    if (!key) return makeResult("KEY_NOT_PUBLISHED", issuer, null);
    const rawSignature = own(evidence, "signature");
    if (
      typeof rawSignature !== "string" ||
      !fullMatch(/^0x[0-9a-f]{128}$/, rawSignature) ||
      !verifyEd25519Raw(key.raw, digestBytes(computedDigest), Buffer.from(rawSignature.slice(2), "hex"))
    ) {
      return makeResult("BAD_SIGNATURE", issuer, key.thumbprint);
    }

    let receiptDigest: string;
    let termsHash: string;
    try {
      receiptDigest = computeReceiptFirstDigest(receiptRaw);
      termsHash = computeReceiptFirstTermsHash(acceptedRaw);
    } catch {
      return makeResult("NOT_CANONICAL", issuer, key.thumbprint);
    }
    if (own(evidence, "receiptDigest") !== receiptDigest) {
      return makeResult("RECEIPT_MISMATCH", issuer, key.thumbprint);
    }
    if (own(evidence, "termsHash") !== termsHash) {
      return makeResult("TERMS_MISMATCH", issuer, key.thumbprint);
    }
    const acceptedCommercePaymentId = own(acceptedRaw, "commercePaymentId");
    if (acceptedCommercePaymentId !== undefined && acceptedCommercePaymentId !== null) {
      if (
        typeof acceptedCommercePaymentId !== "string" ||
        acceptedCommercePaymentId.length < 8 ||
        acceptedCommercePaymentId.length > 160 ||
        !fullMatch(/^[A-Za-z0-9_.:-]+$/, acceptedCommercePaymentId)
      ) {
        return makeResult("MISSING_FIELD", issuer, key.thumbprint);
      }
      if (own(evidence, "commercePaymentId") !== acceptedCommercePaymentId) {
        return makeResult("RECEIPT_MISMATCH", issuer, key.thumbprint);
      }
    }

    const issuerHost = hostOfUrl(own(evidence, "issuer"));
    const resourceHost = hostOfUrl(own(receiptRaw, "resource"));
    if (
      issuerHost &&
      resourceHost &&
      publicSuffixOwner(issuerHost, []) === publicSuffixOwner(resourceHost, [])
    ) {
      return makeResult("ISSUER_IS_SELLER", issuer, key.thumbprint);
    }

    const checkedAt = own(evidence, "checkedAt") as number;
    const deliveredAt = own(evidence, "deliveredAt") as number;
    const expiry = own(evidence, "expiry") as number;
    if (!(checkedAt <= expiry) || deliveredAt < checkedAt || deliveredAt > expiry) {
      return makeResult("OUTSIDE_VALIDITY", issuer, key.thumbprint);
    }

    const acceptedKeys = readEntry(input, "acceptedKeys");
    if (acceptedKeys.present && acceptedKeys.value !== null) {
      if (!Array.isArray(acceptedKeys.value)) {
        return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
      }
      const listed =
        key.thumbprint !== null && acceptedKeys.value.includes(key.thumbprint);
      if (!listed) return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
    }
    return makeResult("BOUND", issuer, key.thumbprint);
  } catch {
    return makeResult("MISSING_FIELD", issuer, null);
  }
}

/** Build the deterministic report message body for a signed evidence object. */
export function buildDeliveryReportMessage(evidence: unknown): string {
  const message: DeliveryReportMessage = { schema: DELIVERY_REPORT_SCHEMA, evidence };
  try {
    return canonicalizeJcs(message);
  } catch {
    try {
      return JSON.stringify(message);
    } catch {
      return `{"schema":"${DELIVERY_REPORT_SCHEMA}","evidence":null}`;
    }
  }
}

/**
 * POST a delivery report message to a seller or issuer report endpoint over HTTPS.
 * Never throws; returns the HTTP status and parsed JSON body when available.
 */
export async function requestDeliveryEvidence(
  endpointOrOptions: string | RequestDeliveryEvidenceOptions,
  maybeOptions: RequestDeliveryEvidenceOptions = {}
): Promise<RequestDeliveryEvidenceResult> {
  try {
    const options: RequestDeliveryEvidenceOptions =
      typeof endpointOrOptions === "string"
        ? { ...maybeOptions, endpoint: endpointOrOptions }
        : endpointOrOptions && typeof endpointOrOptions === "object"
          ? endpointOrOptions
          : {};
    const endpoint =
      typeof options.endpoint === "string"
        ? options.endpoint
        : typeof options.url === "string"
          ? options.url
          : "";
    if (!endpoint) {
      return { ok: false, status: 0, body: null, code: "MISSING_FIELD", error: "endpoint is required" };
    }
    const message =
      typeof options.message === "string"
        ? options.message
        : buildDeliveryReportMessage(options.evidence);
    const fetchImpl = typeof options.fetch === "function" ? options.fetch : globalThis.fetch;
    const timeoutMs =
      typeof options.timeoutMs === "number" && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? Math.min(30_000, Math.max(50, Math.floor(options.timeoutMs)))
        : 5_000;
    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
      ...integratorHeaders(options.integrator),
    };
    if (options.headers && typeof options.headers === "object") {
      for (const [key, value] of Object.entries(options.headers)) {
        if (typeof value === "string") headers[key] = value;
      }
    }
    const response = await safeFetch(
      fetchImpl,
      endpoint,
      { method: "POST", headers, body: message },
      timeoutMs
    );
    let body: unknown = null;
    try {
      const text = await response.text();
      if (typeof text === "string" && text.length > MAX_DELIVERY_REPORT_RESPONSE_BYTES) {
        return { ok: false, status: 0, body: null, code: "DELIVERY_REPORT_FAILED", error: "response too large" };
      }
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    } catch {
      body = null;
    }
    const status = typeof response.status === "number" ? response.status : 0;
    const ok = Boolean(response.ok);
    return ok ? { ok: true, status, body } : { ok: false, status, body, code: "DELIVERY_REPORT_FAILED" };
  } catch (error) {
    const message = error instanceof Error ? error.message : "delivery report failed";
    return { ok: false, status: 0, body: null, code: "DELIVERY_REPORT_FAILED", error: message };
  }
}

/**
 * Fetch the signer JWKS from `{issuer}/.well-known/jwks.json` (unless supplied) and
 * verify delivery evidence. Malformed input and transport failures never throw.
 */
export async function verifyDeliveryEvidenceRemote(
  input: VerifyDeliveryEvidenceRemoteInput,
  options: PrecheckRemoteOptions = {}
): Promise<DeliveryEvidenceRemoteVerificationResult> {
  let issuer: string | null = null;
  try {
    const evidenceRaw = own(input, "evidence");
    if (isRecord(evidenceRaw) && typeof evidenceRaw.issuer === "string") {
      issuer = evidenceRaw.issuer;
    }
    let jwks: ReceiptFirstV2Jwks | null;
    if (hasOwn(input, "jwks") && own(input, "jwks") !== undefined) {
      jwks = (own(input, "jwks") ?? null) as ReceiptFirstV2Jwks | null;
    } else if (isIssuerOrigin(issuer)) {
      jwks = await fetchPrecheckJwks(issuer, {
        fetch: (options.fetch ?? input.fetch) as typeof fetch | undefined,
        timeoutMs: options.timeoutMs ?? input.timeoutMs,
      });
    } else {
      jwks = null;
    }
    const result = verifyDeliveryEvidence({
      evidence: evidenceRaw as Record<string, unknown>,
      receipt: own(input, "receipt") as Record<string, unknown>,
      accepted: own(input, "accepted") as Record<string, unknown>,
      jwks,
      ...(hasOwn(input, "acceptedKeys") ? { acceptedKeys: own(input, "acceptedKeys") as string[] | null } : {}),
    });
    return { ...result, jwks };
  } catch {
    return { ...makeResult("MISSING_FIELD", issuer, null), jwks: null };
  }
}
