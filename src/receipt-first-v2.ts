import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { isIP } from "node:net";

/**
 * Normative x402 Mode 1 (receipt-first EIP-3009 nonce) receipt verifier.
 * Implements the frozen x402 #4932 receipt-first text and buyer allowlist.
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
  "EXPIRED",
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
  checkedAt: number | string;
  expiry: number | string;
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
  settledAt: number | string;
  jwks: ReceiptFirstV2Jwks | null;
  policyObject: unknown | null;
  publicSuffixes: string[];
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

function lower(value: unknown): string {
  return String(value ?? "").toLowerCase();
}

/** Case-insensitive field match. Absent, null and empty values match nothing. */
function sameField(left: unknown, right: unknown): boolean {
  if (
    left === undefined ||
    left === null ||
    left === "" ||
    right === undefined ||
    right === null ||
    right === ""
  ) {
    return false;
  }
  return lower(left) === lower(right);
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
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") return null;
  let raw: Buffer | null = null;
  let thumbprint: string | null = null;
  if (typeof jwk.x === "string") {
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

function intValue(value: unknown): bigint | null {
  if (typeof value === "bigint") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return null;
    return BigInt(Math.trunc(value));
  }
  if (typeof value === "string" && /^-?\d+$/.test(value.trim())) {
    try {
      return BigInt(value.trim());
    } catch {
      return null;
    }
  }
  return null;
}

/** Strict uint integer parse for authorization.validBefore. Malformed values return null. */
function validBeforeValue(value: unknown): bigint | null {
  if (typeof value === "bigint") return value >= 0n ? value : null;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) return null;
    return BigInt(value);
  }
  if (typeof value === "string" && /^\d+$/.test(value)) {
    try {
      return BigInt(value);
    } catch {
      return null;
    }
  }
  return null;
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
  const receiptRaw = input?.receipt;
  const issuer =
    isRecord(receiptRaw) && typeof receiptRaw.issuer === "string" ? receiptRaw.issuer : null;
  if (!isRecord(receiptRaw)) return makeResult("MISSING_FIELD", issuer, null);

  const r = receiptRaw as Record<string, unknown>;
  const accepted = input.accepted;
  const authorization = input.authorization;
  if (!isRecord(accepted) || !isRecord(authorization)) {
    return makeResult("MISSING_FIELD", issuer, null);
  }

  if (Object.prototype.hasOwnProperty.call(r, "nonce") || Object.prototype.hasOwnProperty.call(r, "authorizationHash")) {
    return makeResult("NONCE_IN_RECEIPT", issuer, null);
  }
  for (const field of RECEIPT_FIRST_V2_REQUIRED_FIELDS) {
    const value = r[field];
    if (value === undefined || value === null || value === "") {
      return makeResult("MISSING_FIELD", issuer, null);
    }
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

  if (!sameField(authorization.nonce, receiptDigest)) {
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
  if (r.alg === undefined || r.alg === null || r.alg === "") {
    return makeResult("MISSING_ALGORITHM", issuer, null);
  }
  if (r.alg !== "Ed25519") {
    return makeResult("WRONG_ALGORITHM", issuer, null);
  }

  const key = findIssuerKey(input.jwks, r.keyId);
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
  if (lower(r.termsHash) !== termsHash) {
    return makeResult("TERMS_MISMATCH", issuer, key.thumbprint);
  }
  if (r.resource !== input.requestedUrl) {
    return makeResult("RESOURCE_MISMATCH", issuer, key.thumbprint);
  }

  const issuerHost = hostOfUrl(String(r.issuer));
  const resourceHost = hostOfUrl(String(input.requestedUrl ?? ""));
  if (publicSuffixOwner(issuerHost, input.publicSuffixes ?? []) === publicSuffixOwner(resourceHost, input.publicSuffixes ?? [])) {
    return makeResult("ISSUER_IS_SELLER", issuer, key.thumbprint);
  }

  if (!sameField(r.payer, authorization.from)) {
    return makeResult("PAYER_MISMATCH", issuer, key.thumbprint);
  }
  if (!sameField(authorization.to, accepted.payTo) || !sameField(authorization.value, accepted.amount)) {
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
  if (input.policyObject === null || input.policyObject === undefined) {
    return makeResult("POLICY_UNAVAILABLE", issuer, key.thumbprint);
  }
  let policyDigest: string;
  try {
    policyDigest = computePolicyVersion(input.policyObject);
  } catch {
    return makeResult("POLICY_MISMATCH", issuer, key.thumbprint);
  }
  if (policyVersion !== policyDigest) {
    return makeResult("POLICY_MISMATCH", issuer, key.thumbprint);
  }

  const rawValidBefore = authorization.validBefore;
  if (rawValidBefore === undefined || rawValidBefore === null || rawValidBefore === "") {
    return makeResult("AUTHORIZATION_OUTLIVES_RECEIPT", issuer, key.thumbprint);
  }
  const validBefore = validBeforeValue(rawValidBefore);
  if (validBefore === null) {
    return makeResult("EXPIRED", issuer, key.thumbprint);
  }
  const expiry = intValue(r.expiry);
  if (expiry === null || validBefore > expiry) {
    return makeResult("AUTHORIZATION_OUTLIVES_RECEIPT", issuer, key.thumbprint);
  }
  const checkedAt = intValue(r.checkedAt);
  const settledAt = intValue(input.settledAt);
  if (checkedAt === null || settledAt === null) {
    return makeResult("OUTSIDE_RECEIPT_WINDOW", issuer, key.thumbprint);
  }
  if (!(checkedAt <= settledAt && settledAt <= expiry)) {
    return makeResult("OUTSIDE_RECEIPT_WINDOW", issuer, key.thumbprint);
  }

  // Buyer acceptedKeys allowlist, evaluated last. Absent/null means no list; [] accepts nobody.
  if (input.acceptedKeys !== undefined && input.acceptedKeys !== null) {
    if (!Array.isArray(input.acceptedKeys)) {
      return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
    }
    const listed = key.thumbprint !== null && input.acceptedKeys.includes(key.thumbprint);
    if (!listed) return makeResult("ISSUER_NOT_ALLOWED", issuer, key.thumbprint);
  }

  return makeResult("BOUND", issuer, key.thumbprint);
}

export const decideReceiptFirstV2 = verifyReceiptFirstV2;
export const checkReceiptFirstV2 = verifyReceiptFirstV2;
export const verifyReceiptFirstReceipt = verifyReceiptFirstV2;
export const evaluateReceiptFirstV2 = verifyReceiptFirstV2;

/** Boolean convenience wrapper. Always use the structured verifier when the buyer needs the issuer. */
export function isReceiptFirstV2Bound(input: ReceiptFirstV2VerificationInput): boolean {
  return verifyReceiptFirstV2(input).bound;
}
