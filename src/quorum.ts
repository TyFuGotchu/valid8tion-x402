import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canonicalizeJcs } from "./receipt-first-v2.js";

/**
 * Offline verification for the Valid8tion Network multi-witness quorum
 * (valid8.quorum.v1). One active eligible witness casts one equal vote.
 * A wallet balance never changes verdict weight.
 */

export const QUORUM_VERSION = "valid8.quorum.v1" as const;
export const QUORUM_VOTE_WEIGHTING = "equal_one_witness_one_vote" as const;
export const DEFAULT_QUORUM_BASE_URL = "https://quicksilveralgo.com" as const;

export type Valid8WitnessStatus = "active" | "suspended" | "revoked" | string;

export interface Valid8WitnessRecord {
  witnessId: string;
  kid?: string;
  evmAddress?: string;
  publicKeyBase64Url?: string;
  ed25519PublicKeyBase64Url?: string;
  publicKey?: string;
  algorithm?: string;
  tier?: string;
  status: Valid8WitnessStatus;
  registeredAt?: string | null;
  lastVerifiedAt?: string | null;
  lastHeartbeatAt?: string | null;
  label?: string;
  [key: string]: unknown;
}

export interface Valid8QuorumSignature {
  witnessId: string;
  kid?: string;
  algorithm?: string;
  signatureBase64Url: string;
  signedAt?: string;
  /** Optional convenience field. Never trusted over the active witness registry. */
  publicKeyBase64Url?: string;
  [key: string]: unknown;
}

export interface Valid8QuorumBundle {
  version: typeof QUORUM_VERSION | string;
  decisionId: string;
  artifactHash: string;
  artifact: Record<string, unknown>;
  threshold: number;
  signaturesCount?: number;
  quorumMet?: boolean;
  signatures: Valid8QuorumSignature[];
  [key: string]: unknown;
}

export interface Valid8QuorumRejectedSignature {
  witnessId?: string;
  kid?: string;
  reason: string;
}

export interface VerifyQuorumResult {
  valid: boolean;
  quorumMet: boolean;
  validSignaturesCount: number;
  requiredThreshold: number;
  verifiedWitnessIds: string[];
  rejectedSignatures: Valid8QuorumRejectedSignature[];
  artifactHash: string | null;
  decisionId: string | null;
  error?: string;
}

export interface VerifyQuorumBundleOptions {
  minThreshold?: number;
  now?: number;
}

export type SignersDocOrWitnesses =
  | Valid8WitnessRecord[]
  | {
      witnessQuorum?: { activeWitnesses?: Valid8WitnessRecord[] };
      activeWitnesses?: Valid8WitnessRecord[];
      witnesses?: Valid8WitnessRecord[];
      clearanceSigners?: Array<{ keyId?: string; publicKey?: string; status?: string; validFrom?: string; [key: string]: unknown }>;
    };

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function unsignedArtifact(artifact: unknown): Record<string, unknown> | null {
  if (!isRecord(artifact)) return null;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(artifact)) {
    if (key === "signature") continue;
    out[key] = value;
  }
  return out;
}

/** SHA-256 over RFC 8785 JCS canonical bytes of the artifact payload (excluding the outer signature). */
export function computeQuorumArtifactHash(artifact: unknown): string | null {
  const unsigned = unsignedArtifact(artifact);
  if (!unsigned) return null;
  try {
    const canonical = canonicalizeJcs(unsigned);
    return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
  } catch {
    return null;
  }
}

function decodePublicKey(value: string): Buffer | null {
  const text = value.trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(text)) return null;
  let raw: Buffer;
  try {
    raw = Buffer.from(text, "base64url");
  } catch {
    return null;
  }
  if (raw.length !== 32 || raw.toString("base64url") !== text) return null;
  if (raw.every((byte) => byte === 0)) return null;
  try {
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
    createPublicKey({ key: spki, format: "der", type: "spki" });
  } catch {
    return null;
  }
  return raw;
}

function verifyEd25519(publicKeyBase64Url: string, message: Buffer, signatureBase64Url: string): boolean {
  const raw = decodePublicKey(publicKeyBase64Url);
  if (!raw) return false;
  const text = signatureBase64Url.trim();
  if (!/^[A-Za-z0-9_-]{86}$/.test(text)) return false;
  let signature: Buffer;
  try {
    signature = Buffer.from(text, "base64url");
  } catch {
    return false;
  }
  if (signature.length !== 64 || signature.toString("base64url") !== text) return false;
  try {
    const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]);
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    return cryptoVerify(null, message, key, signature);
  } catch {
    return false;
  }
}

function witnessKey(witness: Valid8WitnessRecord): string {
  const key = witness.publicKeyBase64Url ?? witness.ed25519PublicKeyBase64Url ?? witness.publicKey;
  return typeof key === "string" ? key.trim() : "";
}

function collectWitnesses(source: SignersDocOrWitnesses): Valid8WitnessRecord[] {
  if (Array.isArray(source)) return source.filter(isRecord) as unknown as Valid8WitnessRecord[];
  if (!isRecord(source)) return [];
  const out: Valid8WitnessRecord[] = [];
  const add = (list: unknown) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (isRecord(item)) out.push(item as unknown as Valid8WitnessRecord);
    }
  };
  add(source.witnessQuorum?.activeWitnesses);
  add(source.activeWitnesses);
  add(source.witnesses);
  if (Array.isArray(source.clearanceSigners)) {
    for (const item of source.clearanceSigners) {
      if (!isRecord(item)) continue;
      if (typeof item.keyId !== "string" || typeof item.publicKey !== "string") continue;
      out.push({
        witnessId: item.keyId,
        kid: item.keyId,
        publicKeyBase64Url: item.publicKey,
        algorithm: "Ed25519",
        tier: "genesis",
        status: typeof item.status === "string" ? item.status : "active",
        registeredAt: typeof item.validFrom === "string" ? item.validFrom : null,
      });
    }
  }
  return out;
}

/**
 * Verify a valid8.quorum.v1 bundle offline using RFC 8785 JCS canonicalization and
 * Ed25519 verification. Never trusts caller-supplied public keys. Deduplicates by
 * both witnessId and public key so the same key cannot double-vote.
 */
export function verifyQuorumBundle(
  bundle: unknown,
  signersDocOrWitnesses: SignersDocOrWitnesses,
  options: VerifyQuorumBundleOptions = {}
): VerifyQuorumResult {
  const base: VerifyQuorumResult = {
    valid: false,
    quorumMet: false,
    validSignaturesCount: 0,
    requiredThreshold: Math.max(1, options.minThreshold ?? 1),
    verifiedWitnessIds: [],
    rejectedSignatures: [],
    artifactHash: null,
    decisionId: null,
  };
  if (!isRecord(bundle)) return { ...base, error: "invalid_bundle" };
  const decisionId = typeof bundle.decisionId === "string" ? bundle.decisionId : null;
  const claimedHash = typeof bundle.artifactHash === "string" ? bundle.artifactHash : null;
  if (bundle.version !== QUORUM_VERSION) {
    return { ...base, decisionId, artifactHash: claimedHash, error: "unsupported_version" };
  }
  const rawThreshold = Number(bundle.threshold);
  const bundleThreshold = Number.isInteger(rawThreshold) && rawThreshold >= 1 ? rawThreshold : 1;
  const requiredThreshold = Math.max(bundleThreshold, Math.max(1, options.minThreshold ?? 1));
  base.requiredThreshold = requiredThreshold;

  const unsigned = unsignedArtifact(bundle.artifact);
  if (!unsigned) {
    return { ...base, decisionId, artifactHash: claimedHash, error: "invalid_artifact" };
  }
  let payload: Buffer;
  let computedHash: string;
  try {
    const canonical = canonicalizeJcs(unsigned);
    payload = Buffer.from(canonical, "utf8");
    computedHash = `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
  } catch {
    return { ...base, decisionId, artifactHash: claimedHash, error: "invalid_artifact" };
  }
  base.artifactHash = computedHash;

  if (!claimedHash || claimedHash !== computedHash) {
    return {
      ...base,
      error: "artifact_hash_mismatch",
      rejectedSignatures: [{ reason: "artifact_hash_mismatch" }],
    };
  }

  const witnesses = collectWitnesses(signersDocOrWitnesses);
  const byWitnessId = new Map<string, Valid8WitnessRecord>();
  const byKid = new Map<string, Valid8WitnessRecord>();
  for (const witness of witnesses) {
    if (typeof witness.witnessId !== "string" || !witness.witnessId) continue;
    byWitnessId.set(witness.witnessId, witness);
    if (typeof witness.kid === "string" && witness.kid) byKid.set(witness.kid, witness);
  }

  const signatures = Array.isArray(bundle.signatures) ? bundle.signatures : [];
  const seenWitnessIds = new Set<string>();
  const seenPublicKeys = new Set<string>();
  const verified: string[] = [];
  const rejected: Valid8QuorumRejectedSignature[] = [];

  for (const raw of signatures) {
    if (!isRecord(raw)) {
      rejected.push({ reason: "invalid_signature_entry" });
      continue;
    }
    const witnessId = typeof raw.witnessId === "string" ? raw.witnessId.trim() : "";
    const kid = typeof raw.kid === "string" ? raw.kid.trim() : "";
    const signature = typeof raw.signatureBase64Url === "string" ? raw.signatureBase64Url.trim() : "";
    const entryId = witnessId || undefined;
    const entryKid = kid || undefined;
    if (!witnessId || !signature) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "invalid_signature_entry" });
      continue;
    }
    const witness = byWitnessId.get(witnessId) ?? (kid ? byKid.get(kid) : undefined);
    if (!witness) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "unknown_witness" });
      continue;
    }
    if (kid && witness.kid && witness.kid !== kid) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "witness_kid_mismatch" });
      continue;
    }
    if (witness.status !== "active") {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "witness_not_active" });
      continue;
    }
    const key = witnessKey(witness);
    if (!decodePublicKey(key)) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "invalid_witness_key" });
      continue;
    }
    const suppliedKey = typeof raw.publicKeyBase64Url === "string" ? raw.publicKeyBase64Url.trim() : "";
    if (suppliedKey && suppliedKey !== key) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "public_key_mismatch" });
      continue;
    }
    if (seenWitnessIds.has(witness.witnessId)) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "duplicate_witness" });
      continue;
    }
    if (seenPublicKeys.has(key)) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "duplicate_public_key" });
      continue;
    }
    if (!verifyEd25519(key, payload, signature)) {
      rejected.push({ witnessId: entryId, kid: entryKid, reason: "invalid_signature" });
      continue;
    }
    seenWitnessIds.add(witness.witnessId);
    seenPublicKeys.add(key);
    verified.push(witness.witnessId);
  }

  const quorumMet = verified.length >= requiredThreshold;
  return {
    valid: quorumMet,
    quorumMet,
    validSignaturesCount: verified.length,
    requiredThreshold,
    verifiedWitnessIds: verified,
    rejectedSignatures: rejected,
    artifactHash: computedHash,
    decisionId,
  };
}

/** Fetch a valid8.quorum.v1 bundle from the public quorum endpoint. */
export async function fetchQuorumBundle(
  decisionId: string,
  baseUrl: string = DEFAULT_QUORUM_BASE_URL,
  fetchImpl: typeof fetch = fetch
): Promise<Valid8QuorumBundle> {
  const url = `${baseUrl.replace(/\/+$/, "")}/api/network/quorum/${encodeURIComponent(decisionId)}`;
  const response = await fetchImpl(url, { headers: { accept: "application/json" } });
  if (!response.ok) {
    throw new Error(`quorum_bundle_unavailable:${response.status}`);
  }
  const body = (await response.json()) as unknown;
  if (!isRecord(body)) throw new Error("quorum_bundle_invalid");
  return body as unknown as Valid8QuorumBundle;
}
