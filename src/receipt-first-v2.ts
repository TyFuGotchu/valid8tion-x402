import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { isIP } from "node:net";

/**
 * Normative x402 Mode 1 (receipt-first EIP-3009 nonce) receipt verifier.
 * Implements the frozen x402 #4932 receipt-first text, the section 3 and result-code
 * changes in x402 PR #4953, the round-4 verification-context wording, and the buyer
 * allowlist. Tracks conformance suite commit 04362439795421d05427385d180f68133335126b.
 */

export const RECEIPT_FIRST_V2_VERSION = "1" as const;
export const RECEIPT_FIRST_V2_MODE = "receipt_first_eip3009_nonce" as const;

export const RECEIPT_FIRST_V2_REQUIRED_FIELDS = [
  "version",
  "mode",
  "issuer",
  "payer",
  "resource",
  "termsHash",
  "verdict",
  "standing",
  "intentBinding",
  "payToProof",
  "checkedAt",
  "expiry",
  "keyId",
  "signature",
] as const;

export const RECEIPT_FIRST_V2_PAYTO_OUTCOMES = [
  "verified",
  "absent",
  "unchecked",
  "forwarded",
  "malformed",
] as const;

export const RECEIPT_FIRST_V2_RESULT_CODES = [
  "BOUND",
  "NONCE_IN_RECEIPT",
  "MISSING_FIELD",
  "WRONG_MODE",
  "NOT_CANONICAL",
  "NONCE_NOT_RECEIPT_DIGEST",
  "ISSUER_NOT_ORIGIN",
  "MISSING_ALGORITHM",
  "WRONG_ALGORITHM",
  "KEY_NOT_PUBLISHED",
  "BAD_SIGNATURE",
  "TERMS_MISMATCH",
  "RESOURCE_MISMATCH",
  "ISSUER_IS_SELLER",
  "PAYER_MISMATCH",
  "PAYMENT_NOT_TERMS",
  "NOT_APPROVED",
  "EVIDENCE_FAILED",
  "PAYTO_FAILED",
  "POLICY_NOT_PINNED",
  "POLICY_UNAVAILABLE",
  "POLICY_MISMATCH",
  "AUTHORIZATION_OUTLIVES_RECEIPT",
  "OUTSIDE_RECEIPT_WINDOW",
  "ISSUER_NOT_ALLOWED",
] as const;

export type ReceiptFirstV2ResultCode = (typeof RECEIPT_FIRST_V2_RESULT_CODES)[number];

export const RECEIPT_FIRST_V2_DECISION_LABELS = {
  no_list: "no_list",
  empty_list: "empty_list",
} as const;

export interface ReceiptFirstV2Jwk {
  kty?: string;
  crv?: string;
  kid?: string;
  x?: string;
  [key: string]: unknown;
}

export interface ReceiptFirstV2Jwks {
  keys: ReceiptFirstV2Jwk[];
}

export interface ReceiptFirstV2Receipt {
  version: string;
  mode: string;
  issuer: string;
  payer: string;
  resource: string;
  termsHash: string;
  verdict: string;
  standing: unknown;
  intentBinding: unknown;
  payToProof: unknown;
  checkedAt: number;
  expiry: number;
  alg?: string;
  keyId: string;
  signature: string;
  [key: string]: unknown;
}

export interface ReceiptFirstV2AcceptedTerms {
  scheme: string;
  network: string;
  asset: string;
  payTo: string;
  amount: string | number;
  maxTimeoutSeconds?: number;
  extra?: unknown;
  [key: string]: unknown;
}

export interface ReceiptFirstV2Authorization {
  from: string;
  to: string;
  value: string | number;
  validAfter?: string | number;
  validBefore: string | number;
  nonce: string;
  [key: string]: unknown;
}

export interface ReceiptFirstV2VerificationInput {
  receipt: ReceiptFirstV2Receipt | Record<string, unknown>;
  accepted: ReceiptFirstV2AcceptedTerms | Record<string, unknown>;
  authorization: ReceiptFirstV2Authorization | Record<string, unknown>;
  requestedUrl: string;
  jwks: ReceiptFirstV2Jwks | null;
  policyObject: unknown | null;
  publicSuffixes: string[];
  /** After settlement this must be a JSON number with no fractional part. */
  settledAt: number;
  /** Buyer's RFC 7638 SHA-256 JWK thumbprint allowlist. Absent/null means the check does not apply. */
  acceptedKeys?: string[] | null;
}

export interface ReceiptFirstV2VerificationResult {
  result: ReceiptFirstV2ResultCode;
  code: ReceiptFirstV2ResultCode;
  ok: boolean;
  bound: boolean;
  issuer: string | null;
  keyThumbprint: string | null;
}

export class JcsCanonicalizationError extends Error {
  code = "NOT_CANONICAL" as const;

  constructor(message = "Value is not valid RFC 8785 JCS.") {
    super(message);
    this.name = "JcsCanonicalizationError";
  }
}

function hasUnpairedSurrogate(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = index + 1 < value.length ? value.charCodeAt(index + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        index += 1;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return true;
  }
  return false;
}

function stringToJcs(value: string): string {
  if (hasUnpairedSurrogate(value)) {
    throw new JcsCanonicalizationError("Unpaired UTF-16 surrogate in JSON string.");
  }
  return JSON.stringify(value);
}

function numberToJcs(value: number): string {
  if (!Number.isFinite(value)) throw new JcsCanonicalizationError("Non-finite JSON number.");
  if (value === 0) return "0";
  if (Math.abs(value) >= 2 ** 53) {
    throw new JcsCanonicalizationError("integer too large for JCS");
  }
  if (Number.isInteger(value)) return String(value);
  return JSON.stringify(value);
}

function writeJcs(value: unknown, seen: Set<object>): string {
  if (value === null) return "null";
  if (typeof value === "string") return stringToJcs(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return numberToJcs(value);
  if (typeof value === "bigint") {
    if (value >= 2n ** 53n || value <= -(2n ** 53n)) {
      throw new JcsCanonicalizationError("integer too large for JCS");
    }
    return value.toString();
  }
  if (typeof value !== "object") throw new JcsCanonicalizationError("Unsupported JSON value.");
  if (seen.has(value)) throw new JcsCanonicalizationError("Cyclic JSON value.");
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      const items: string[] = [];
      for (const item of value) {
        if (item === undefined) throw new JcsCanonicalizationError("Undefined array element.");
        items.push(writeJcs(item, seen));
      }
      return `[${items.join(",")}]`;
    }
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record);
    for (const key of keys) {
      if (hasUnpairedSurrogate(key)) {
        throw new JcsCanonicalizationError("Unpaired UTF-16 surrogate in JSON string.");
      }
    }
    // RFC 8785 orders object keys by UTF-16 code units, the same order as JS `<` and `>`.
    keys.sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
    const fields: string[] = [];
    for (const key of keys) {
      const entry = record[key];
      if (entry === undefined) throw new JcsCanonicalizationError("Undefined object member.");
      fields.push(`${stringToJcs(key)}:${writeJcs(entry, seen)}`);
    }
    return `{${fields.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

/** Strict RFC 8785 JCS canonicalization. Rejects non-finite and unsafe numbers and unpaired UTF-16 surrogates; sorts keys by UTF-16 code units. */
export function canonicalizeJcs(value: unknown): string {
  return writeJcs(value, new Set());
}

/** Alias for callers that use lowercase JCS naming. */
export const jcsCanonicalize = canonicalizeJcs;

/** SHA-256 hex (no 0x) over JCS(value). */
export function jcsSha256Hex(value: unknown): string {
  return createHash("sha256").update(canonicalizeJcs(value), "utf8").digest("hex");
}

/** Digest form 0x + SHA-256(JCS(value)). */
export function jcsDigest(value: unknown): string {
  return `0x${jcsSha256Hex(value)}`;
}

export const computeJcsDigest = jcsDigest;

/** Receipt fields without signature, keeping own keys such as "__proto__" via object rest. */
function receiptWithoutSignature(receipt: Record<string, unknown>): Record<string, unknown> {
  const { signature: _signature, ...rest } = receipt;
  return rest;
}

/** 0x + SHA-256(JCS(receipt without signature)). The digest is always rebuilt from fields. */
export function computeReceiptFirstDigest(receipt: Record<string, unknown>): string {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw new JcsCanonicalizationError("A receipt object is required.");
  }
  return jcsDigest(receiptWithoutSignature(receipt));
}

export const receiptFirstDigest = computeReceiptFirstDigest;

/** 0x + SHA-256(JCS(accepted terms)). */
export function computeReceiptFirstTermsHash(accepted: Record<string, unknown>): string {
  return jcsDigest(accepted);
}

export const receiptFirstTermsHash = computeReceiptFirstTermsHash;

/** Digest string bound into intentBinding.policyVersion: sha256:<64 lowercase hex>. */
export function computePolicyVersion(policyObject: unknown): string {
  return `sha256:${jcsSha256Hex(policyObject)}`;
}

export const computeReceiptFirstPolicyVersion = computePolicyVersion;

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function fullMatch(pattern: RegExp, value: string): boolean {
  const match = pattern.exec(value);
  return match !== null && match[0] === value;
}

function absent(value: unknown): boolean {
  return value === undefined || value === null || value === "";
}

/** A JSON integer is a number with no fraction (non-finite numbers pass here and fail JCS as NOT_CANONICAL). */
function whole(value: unknown): value is number {
  return typeof value === "number" && (Number.isInteger(value) || !Number.isFinite(value));
}

/** A parsed JSON number with no fractional part; non-finite values are not JSON numbers. */
function finiteWhole(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && Number.isInteger(value);
}

const RECEIPT_FIRST_V2_CONTEXT_KEYS = [
  "accepted",
  "authorization",
  "requestedUrl",
  "jwks",
  "policyObject",
  "publicSuffixes",
] as const;

interface ContextEntry {
  present: boolean;
  value: unknown;
}

function readContextEntry(input: unknown, key: string): ContextEntry {
  if (!isRecord(input)) return { present: false, value: undefined };
  if (!Object.prototype.hasOwnProperty.call(input, key)) {
    return { present: false, value: undefined };
  }
  const value = (input as Record<string, unknown>)[key];
  return { present: value !== undefined, value };
}

/** Required context keys are judged on presence, not truthiness; present null stays present. */
function hasMissingContext(input: unknown): boolean {
  for (const key of RECEIPT_FIRST_V2_CONTEXT_KEYS) {
    if (!readContextEntry(input, key).present) return true;
  }
  const settled = readContextEntry(input, "settledAt");
  if (!settled.present || settled.value === null || !finiteWhole(settled.value)) {
    return true;
  }
  return false;
}

/** Lowercase string or integer text. null for every non-scalar or non-integer value. */
function scalarText(value: unknown): string | null {
  if (typeof value === "string") return value.toLowerCase();
  if (typeof value === "number" && Number.isInteger(value)) return String(value);
  return null;
}

/** Case-insensitive scalar field match. Absent, null, empty and non-scalar values match nothing. */
function sameField(left: unknown, right: unknown): boolean {
  const leftText = scalarText(left);
  if (absent(leftText)) return false;
  return leftText === scalarText(right);
}

function dictOutcome(value: unknown): unknown {
  return isRecord(value) ? value.outcome : undefined;
}

function findIssuerKey(
  jwks: ReceiptFirstV2Jwks | null,
  kid: unknown
): { jwk: ReceiptFirstV2Jwk; raw: Buffer | null; thumbprint: string | null } | null {
  if (!isRecord(jwks) || !Array.isArray(jwks.keys) || typeof kid !== "string") return null;
  const matches = jwks.keys.filter((candidate) => isRecord(candidate) && candidate.kid === kid);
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
    return { jwk, raw: null, thumbprint: null };
  }
  return { jwk, raw, thumbprint };
}

/** RFC 7638 SHA-256 JWK thumbprint for an Ed25519 OKP JWK. Returns null for other key shapes. */
export function rfc7638Thumbprint(jwk: ReceiptFirstV2Jwk | string | null | undefined): string | null {
  if (!jwk) return null;
  if (typeof jwk === "string") {
    try {
      const raw = Buffer.from(jwk, "base64url");
      const x = raw.toString("base64url");
      return createHash("sha256")
        .update(canonicalizeJcs({ crv: "Ed25519", kty: "OKP", x }), "utf8")
        .digest("base64url");
    } catch {
      return null;
    }
  }
  if (!isRecord(jwk) || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") return null;
  try {
    const raw = Buffer.from(jwk.x, "base64url");
    const x = raw.toString("base64url");
    return createHash("sha256")
      .update(canonicalizeJcs({ crv: "Ed25519", kty: "OKP", x }), "utf8")
      .digest("base64url");
  } catch {
    return null;
  }
}

export const receiptFirstKeyThumbprint = rfc7638Thumbprint;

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

function hostOfUrl(url: string): string {
  try {
    const parsed = new URL(url);
    let host = parsed.hostname.toLowerCase();
    if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
    return host.replace(/\.+$/, "");
  } catch {
    return "";
  }
}

/**
 * Public Suffix List owner algorithm. Longest matching rule, wildcard rules, exception rules,
 * and the list's default "*" rule when no explicit rule matches. IP literals and names that
 * are themselves public suffixes stand for themselves.
 */
export function publicSuffixOwner(host: string, rules: readonly string[] | Set<string>): string {
  const normalized = host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!normalized) return "";
  if (isIP(normalized) !== 0) return normalized;
  const ruleSet = rules instanceof Set ? rules : new Set(rules);
  const parts = normalized.split(".");
  const tail = (count: number) => parts.slice(parts.length - count).join(".");
  let matched = 1;
  for (let index = 1; index <= parts.length; index += 1) {
    if (ruleSet.has(`!${tail(index)}`)) {
      matched = index - 1;
      break;
    }
    if (
      ruleSet.has(tail(index)) ||
      (index > 1 && ruleSet.has(`*.${tail(index - 1)}`))
    ) {
      matched = index;
    }
  }
  return parts.length > matched ? tail(matched + 1) : normalized;
}

export const receiptFirstOwner = publicSuffixOwner;
export const registrableDomain = publicSuffixOwner;

export function receiptFirstIssuerHost(issuer: string): string {
  return hostOfUrl(issuer);
}

/** Unsigned integer text, as the reference checker parses validBefore. Malformed values return NaN. */
function uint(value: unknown): number {
  const text = scalarText(value);
  return text !== null && fullMatch(/^[0-9]+$/, text) ? Number(value) : Number.NaN;
}

function makeResult(
  result: ReceiptFirstV2ResultCode,
  issuer: string | null,
  keyThumbprint: string | null
): ReceiptFirstV2VerificationResult {
  return {
    result,
    code: result,
    ok: result === "BOUND",
    bound: result === "BOUND",
    issuer,
    keyThumbprint,
  };
}

/**
 * Verify one Mode 1 receipt-first EIP-3009 case, then apply the buyer's acceptedKeys
 * allowlist last. Strictly distinguishes no list (absent/null) from an empty list ([]).
 */
export function verifyReceiptFirstV2(
  input: ReceiptFirstV2VerificationInput
): ReceiptFirstV2VerificationResult {
  let issuer: string | null = null;
  try {
    const receiptRaw = readContextEntry(input, "receipt").value;
    if (isRecord(receiptRaw) && typeof receiptRaw.issuer === "string") {
      issuer = receiptRaw.issuer;
    }
    // The context rule runs before the result-code table: missing keys and malformed
    // settledAt both report MISSING_FIELD.
    if (hasMissingContext(input)) return makeResult("MISSING_FIELD", issuer, null);
    if (!isRecord(receiptRaw)) return makeResult("MISSING_FIELD", issuer, null);

    const r = receiptRaw as Record<string, unknown>;
    const accepted = readContextEntry(input, "accepted").value;
    const authorization = readContextEntry(input, "authorization").value;
    const requestedUrl = readContextEntry(input, "requestedUrl").value;
    const jwks = readContextEntry(input, "jwks").value;
    const policyObject = readContextEntry(input, "policyObject").value;
    const publicSuffixes = readContextEntry(input, "publicSuffixes").value;
    const settledAt = readContextEntry(input, "settledAt").value as number;
    const acceptedKeysEntry = readContextEntry(input, "acceptedKeys");
    if (!isRecord(accepted) || !isRecord(authorization)) {
      return makeResult("MISSING_FIELD", issuer, null);
    }

    if (
    Object.prototype.hasOwnProperty.call(r, "nonce") ||
    Object.prototype.hasOwnProperty.call(r, "authorizationHash")
  ) {
    return makeResult("NONCE_IN_RECEIPT", issuer, null);
  }
  for (const field of RECEIPT_FIRST_V2_REQUIRED_FIELDS) {
    const value = Object.prototype.hasOwnProperty.call(r, field) ? r[field] : undefined;
    if (absent(value)) {
      return makeResult("MISSING_FIELD", issuer, null);
    }
  }
  if (!whole(r.checkedAt) || !whole(r.expiry)) {
    return makeResult("MISSING_FIELD", issuer, null);
  }
  if (r.version !== RECEIPT_FIRST_V2_VERSION || r.mode !== RECEIPT_FIRST_V2_MODE) {
    return makeResult("WRONG_MODE", issuer, null);
  }

  let receiptDigest: string;
  let termsHash: string;
  try {
    receiptDigest = jcsDigest(receiptWithoutSignature(r));
    termsHash = jcsDigest(accepted);
  } catch {
    return makeResult("NOT_CANONICAL", issuer, null);
  }

  if (!sameField(authorization?.nonce, receiptDigest)) {
    return makeResult("NONCE_NOT_RECEIPT_DIGEST", issuer, null);
  }
  if (typeof r.issuer !== "string") {
    return makeResult("ISSUER_NOT_ORIGIN", issuer, null);
  }
  try {
    const parsedIssuer = new URL(r.issuer);
    if (parsedIssuer.protocol !== "https:" || parsedIssuer.origin !== r.issuer) {
      return makeResult("ISSUER_NOT_ORIGIN", issuer, null);
    }
  } catch {
    return makeResult("ISSUER_NOT_ORIGIN", issuer, null);
  }
  if (absent(r.alg)) {
    return makeResult("MISSING_ALGORITHM", issuer, null);
  }
  if (r.alg !== "Ed25519") {
    return makeResult("WRONG_ALGORITHM", issuer, null);
  }

  const key = findIssuerKey(jwks as ReceiptFirstV2Jwks | null, r.keyId);
  if (!key) return makeResult("KEY_NOT_PUBLISHED", issuer, null);
  if (
    typeof r.signature !== "string" ||
    !fullMatch(/^0x[0-9a-f]{128}$/, r.signature) ||
    !verifyEd25519Raw(
      key.raw,
      Buffer.from(receiptDigest.slice(2), "hex"),
      Buffer.from(r.signature.slice(2), "hex")
    )
  ) {
    return makeResult("BAD_SIGNATURE", issuer, key.thumbprint);
  }
  if (r.termsHash !== termsHash) {
    return makeResult("TERMS_MISMATCH", issuer, key.thumbprint);
  }
  if (r.resource !== requestedUrl) {
    return makeResult("RESOURCE_MISMATCH", issuer, key.thumbprint);
  }

  const issuerHost = hostOfUrl(String(r.issuer));
  const resourceHost = hostOfUrl(String(requestedUrl ?? ""));
  const suffixRules = (publicSuffixes ?? []) as readonly string[];
  if (publicSuffixOwner(issuerHost, suffixRules) === publicSuffixOwner(resourceHost, suffixRules)) {
    return makeResult("ISSUER_IS_SELLER", issuer, key.thumbprint);
  }

  if (!sameField(r.payer, authorization?.from)) {
    return makeResult("PAYER_MISMATCH", issuer, key.thumbprint);
  }
  if (
    !sameField(authorization?.to, accepted?.payTo) ||
    !sameField(authorization?.value, accepted?.amount)
  ) {
    return makeResult("PAYMENT_NOT_TERMS", issuer, key.thumbprint);
  }
  if (r.verdict !== "approve") {
    return makeResult("NOT_APPROVED", issuer, key.thumbprint);
  }
  if (dictOutcome(r.standing) !== "pass" || dictOutcome(r.intentBinding) !== "pass") {
    return makeResult("EVIDENCE_FAILED", issuer, key.thumbprint);
  }
  if (!(RECEIPT_FIRST_V2_PAYTO_OUTCOMES as readonly unknown[]).includes(dictOutcome(r.payToProof))) {
    return makeResult("PAYTO_FAILED", issuer, key.thumbprint);
  }

  const intentBinding = isRecord(r.intentBinding) ? r.intentBinding : {};
  const policyVersion = intentBinding.policyVersion;
  if (typeof policyVersion !== "string" || !fullMatch(/^sha256:[0-9a-f]{64}$/, policyVersion)) {
    return makeResult("POLICY_NOT_PINNED", issuer, key.thumbprint);
  }
  if (policyObject === null || policyObject === undefined) {
    return makeResult("POLICY_UNAVAILABLE", issuer, key.thumbprint);
  }
  let policyDigest: string;
  try {
    policyDigest = computePolicyVersion(policyObject);
  } catch {
    return makeResult("POLICY_MISMATCH", issuer, key.thumbprint);
  }
  if (policyVersion !== policyDigest) {
    return makeResult("POLICY_MISMATCH", issuer, key.thumbprint);
  }

  const validBefore = uint(authorization?.validBefore);
  const expiry = Number(r.expiry);
  if (!(validBefore <= expiry)) {
    return makeResult("AUTHORIZATION_OUTLIVES_RECEIPT", issuer, key.thumbprint);
  }
  const checkedAt = Number(r.checkedAt);
  if (!(checkedAt <= settledAt && settledAt <= expiry)) {
    return makeResult("OUTSIDE_RECEIPT_WINDOW", issuer, key.thumbprint);
  }

  // Buyer acceptedKeys allowlist, evaluated last. Absent/null means no list; [] accepts nobody.
  if (acceptedKeysEntry.present && acceptedKeysEntry.value !== null) {
    if (!Array.isArray(acceptedKeysEntry.value)) {
      return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
    }
    const listed =
      key.thumbprint !== null && acceptedKeysEntry.value.includes(key.thumbprint);
    if (!listed) return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
  }

    return makeResult("BOUND", issuer, key.thumbprint);
  } catch {
    return makeResult("MISSING_FIELD", issuer, null);
  }
}

export const decideReceiptFirstV2 = verifyReceiptFirstV2;
export const checkReceiptFirstV2 = verifyReceiptFirstV2;
export const verifyReceiptFirstReceipt = verifyReceiptFirstV2;
export const evaluateReceiptFirstV2 = verifyReceiptFirstV2;

/** Boolean convenience wrapper. Always use the structured verifier when the buyer needs the issuer. */
export function isReceiptFirstV2Bound(input: ReceiptFirstV2VerificationInput): boolean {
  return verifyReceiptFirstV2(input).bound;
}
