import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonicalizeJcs } from "./receipt-first-v2.js";

/**
 * Offline verification for valid8.liability.v1 Ed25519 liability artifacts emitted by
 * POST /api/x402/authorize-intent for ALLOW, HOLD, and DENY decisions.
 */

export const LIABILITY_SCHEMA_VERSION = "valid8.liability.v1" as const;
export const DEFAULT_LIABILITY_JWKS_URL = "https://valid8tion.xyz/.well-known/jwks.json" as const;

export type LiabilityGuardDecision = "ALLOW" | "HOLD" | "DENY";

export interface LiabilityIntent {
  asset: string;
  maxAmount: string;
  network: string;
  payTo: string;
  resource: string;
}

export interface LiabilityArtifact {
  schemaVersion: typeof LIABILITY_SCHEMA_VERSION;
  artifactId: string;
  issuedAt: string;
  issuedAtUnix: number;
  expiresAt: string;
  expiresAtUnix: number;
  issuer: string;
  keyId: string;
  decision: LiabilityGuardDecision;
  reasonCodes: string[];
  intent: LiabilityIntent;
  policyVersion: string;
  evidenceDigest: string;
  signature: string;
}

export interface LiabilityJwk {
  kty?: string;
  crv?: string;
  kid?: string;
  x?: string;
  alg?: string;
  use?: string;
  [key: string]: unknown;
}

export interface LiabilityJwks {
  keys: LiabilityJwk[];
}

export interface VerifyLiabilityArtifactOptions {
  /** Supplied JWKS for offline verification. When omitted, jwksUrl is fetched. */
  jwks?: LiabilityJwks | null;
  /** JWKS URL. Default: https://valid8tion.xyz/.well-known/jwks.json */
  jwksUrl?: string;
  /** Fetch implementation for JWKS retrieval. */
  fetch?: typeof fetch;
  /** Timeout for JWKS retrieval in milliseconds. Default: 5000. */
  timeoutMs?: number;
  /** Current unix time in seconds for expiry checks. Default: Math.floor(Date.now() / 1000). */
  now?: number;
}

export interface LiabilityArtifactVerification {
  valid: boolean;
  signatureValid: boolean;
  expired: boolean;
  decision: LiabilityGuardDecision | null;
  reasonCodes: string[];
  intent: LiabilityIntent | null;
  evidenceDigest: string | null;
  keyId: string | null;
  error?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function unixSeconds(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return Math.floor(value);
  if (typeof value === "string") {
    const parsed = Date.parse(value);
    if (Number.isFinite(parsed)) return Math.floor(parsed / 1000);
  }
  return null;
}

function verifyEd25519Raw(publicKeyRaw: Buffer | null, message: Buffer, signature: Buffer): boolean {
  try {
    if (!publicKeyRaw || publicKeyRaw.length !== 32 || signature.length !== 64) return false;
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), publicKeyRaw]);
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    return cryptoVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

async function fetchJwks(
  options: VerifyLiabilityArtifactOptions
): Promise<{ jwks: LiabilityJwks | null; error?: string }> {
  if (options.jwks !== undefined && options.jwks !== null) {
    return { jwks: options.jwks };
  }
  const fetchImpl = options.fetch ?? (typeof fetch === "function" ? fetch : undefined);
  if (!fetchImpl) return { jwks: null, error: "jwks_unavailable" };
  const url = options.jwksUrl ?? DEFAULT_LIABILITY_JWKS_URL;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const response = await Promise.race([
      fetchImpl(url, {
        headers: { accept: "application/json" },
        ...(controller ? { signal: controller.signal } : {}),
      }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          controller?.abort();
          reject(new Error("jwks lookup timed out"));
        }, timeoutMs);
      }),
    ]);
    if (!response.ok) return { jwks: null, error: "jwks_unavailable" };
    const body: unknown = await response.json().catch(() => null);
    if (!isRecord(body) || !Array.isArray(body.keys)) return { jwks: null, error: "jwks_unavailable" };
    return { jwks: body as unknown as LiabilityJwks };
  } catch {
    return { jwks: null, error: "jwks_unavailable" };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function shapeError(value: Record<string, unknown>): string | null {
  if (value.schemaVersion !== LIABILITY_SCHEMA_VERSION) return "invalid_schema_version";
  if (typeof value.artifactId !== "string" || value.artifactId.length === 0) return "invalid_shape";
  if (typeof value.issuedAt !== "string" || typeof value.expiresAt !== "string") return "invalid_shape";
  if (typeof value.issuedAtUnix !== "number" || !Number.isFinite(value.issuedAtUnix)) return "invalid_shape";
  if (typeof value.expiresAtUnix !== "number" || !Number.isFinite(value.expiresAtUnix)) return "invalid_shape";
  if (typeof value.issuer !== "string" || typeof value.keyId !== "string" || value.keyId.length === 0) {
    return "invalid_shape";
  }
  if (value.decision !== "ALLOW" && value.decision !== "HOLD" && value.decision !== "DENY") {
    return "invalid_shape";
  }
  if (!Array.isArray(value.reasonCodes) || !value.reasonCodes.every((item) => typeof item === "string")) {
    return "invalid_shape";
  }
  if (typeof value.policyVersion !== "string" || typeof value.evidenceDigest !== "string") {
    return "invalid_shape";
  }
  if (!/^sha256:[0-9a-f]{64}$/.test(value.evidenceDigest)) return "invalid_shape";
  if (typeof value.signature !== "string" || value.signature.length === 0) return "invalid_shape";
  const intent = value.intent;
  if (!isRecord(intent)) return "invalid_shape";
  for (const key of ["asset", "maxAmount", "network", "payTo", "resource"]) {
    if (typeof intent[key] !== "string" || (intent[key] as string).length === 0) return "invalid_shape";
  }
  return null;
}

/**
 * Verify a valid8.liability.v1 artifact offline with supplied JWKS, or fetch the public JWKS.
 * Never throws on malformed input, a bad signature, an expired artifact, or a JWKS failure.
 */
export async function verifyLiabilityArtifact(
  artifact: unknown,
  options: VerifyLiabilityArtifactOptions = {}
): Promise<LiabilityArtifactVerification> {
  const base: LiabilityArtifactVerification = {
    valid: false,
    signatureValid: false,
    expired: false,
    decision: null,
    reasonCodes: [],
    intent: null,
    evidenceDigest: null,
    keyId: null,
  };
  if (!isRecord(artifact)) return { ...base, error: "invalid_shape" };

  const keyId = typeof artifact.keyId === "string" ? artifact.keyId : null;
  const decision =
    artifact.decision === "ALLOW" || artifact.decision === "HOLD" || artifact.decision === "DENY"
      ? artifact.decision
      : null;
  const reasonCodes = Array.isArray(artifact.reasonCodes)
    ? artifact.reasonCodes.filter((item): item is string => typeof item === "string")
    : [];
  const intent = isRecord(artifact.intent) ? (artifact.intent as unknown as LiabilityIntent) : null;
  const evidenceDigest = typeof artifact.evidenceDigest === "string" ? artifact.evidenceDigest : null;

  const now = options.now ?? Math.floor(Date.now() / 1000);
  const rawExpires = artifact.expiresAtUnix;
  const expiresAtUnix =
    typeof rawExpires === "number" && Number.isFinite(rawExpires)
      ? Math.floor(rawExpires)
      : unixSeconds(artifact.expiresAt);
  const expired = expiresAtUnix === null || expiresAtUnix <= now;

  const shape = shapeError(artifact);
  if (shape) {
    return {
      ...base,
      expired,
      decision,
      reasonCodes,
      intent,
      evidenceDigest,
      keyId,
      error: shape,
    };
  }

  const { jwks, error: jwksError } = await fetchJwks(options);
  if (!jwks || !Array.isArray(jwks.keys)) {
    return {
      ...base,
      expired,
      decision,
      reasonCodes,
      intent,
      evidenceDigest,
      keyId,
      error: jwksError ?? "jwks_unavailable",
    };
  }

  const matches = jwks.keys.filter((jwk) => isRecord(jwk) && jwk.kid === keyId);
  if (matches.length === 0) {
    return {
      ...base,
      expired,
      decision,
      reasonCodes,
      intent,
      evidenceDigest,
      keyId,
      error: "key_not_found",
    };
  }

  let signatureBytes: Buffer | null = null;
  try {
    signatureBytes = Buffer.from(artifact.signature as string, "base64url");
    if (signatureBytes.length !== 64) signatureBytes = null;
  } catch {
    signatureBytes = null;
  }

  let payload: Buffer | null = null;
  try {
    const unsigned: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(artifact)) {
      if (key === "signature") continue;
      unsigned[key] = value;
    }
    payload = Buffer.from(canonicalizeJcs(unsigned), "utf8");
  } catch {
    payload = null;
  }

  let signatureValid = false;
  if (signatureBytes && payload) {
    for (const jwk of matches) {
      if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string") continue;
      let raw: Buffer | null = null;
      try {
        raw = Buffer.from(jwk.x, "base64url");
      } catch {
        raw = null;
      }
      if (verifyEd25519Raw(raw, payload, signatureBytes)) {
        signatureValid = true;
        break;
      }
    }
  }

  if (!signatureValid) {
    return {
      ...base,
      expired,
      decision,
      reasonCodes,
      intent,
      evidenceDigest,
      keyId,
      error: "invalid_signature",
    };
  }
  if (expired) {
    return {
      ...base,
      signatureValid: true,
      expired: true,
      decision,
      reasonCodes,
      intent,
      evidenceDigest,
      keyId,
      error: "expired",
    };
  }
  return {
    valid: true,
    signatureValid: true,
    expired: false,
    decision,
    reasonCodes,
    intent,
    evidenceDigest,
    keyId,
  };
}
