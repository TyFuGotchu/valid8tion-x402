import { generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_LIABILITY_JWKS_URL,
  LIABILITY_SCHEMA_VERSION,
  canonicalizeJcs,
  verifyLiabilityArtifact,
  type LiabilityArtifact,
  type LiabilityJwk,
  type LiabilityJwks,
} from "./index.js";

function makeSigner() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" }) as LiabilityJwk;
  const kid = "v8clr_test_key";
  const jwks: LiabilityJwks = { keys: [{ ...jwk, kid, alg: "Ed25519", use: "sig" }] };
  function signArtifact(
    overrides: Partial<Omit<LiabilityArtifact, "signature">> = {},
  ): LiabilityArtifact {
    const unsigned: Omit<LiabilityArtifact, "signature"> = {
      schemaVersion: LIABILITY_SCHEMA_VERSION,
      artifactId: "v8liab_0123456789abcdef0123456789abcdef",
      issuedAt: "2026-12-28T20:00:00.000Z",
      issuedAtUnix: 1_800_000_000,
      expiresAt: "2026-12-28T20:05:00.000Z",
      expiresAtUnix: 1_800_000_300,
      issuer: "https://valid8tion.xyz",
      keyId: kid,
      decision: "ALLOW",
      reasonCodes: ["not_detected", "host_match", "payto_bound"],
      intent: {
        resource: "https://api.seller.example/paid",
        network: "eip155:8453",
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        payTo: "0xB303c98412fDE07780D574BFcbB8Be650745D8c7",
        maxAmount: "5000",
      },
      policyVersion: "sha256:" + "a".repeat(64),
      evidenceDigest: `sha256:${"b".repeat(64)}`,
      ...overrides,
    };
    const signature = sign(
      null,
      Buffer.from(canonicalizeJcs(unsigned), "utf8"),
      privateKey,
    ).toString("base64url");
    return { ...unsigned, signature };
  }
  return { jwks, signArtifact };
}

describe("verifyLiabilityArtifact", () => {
  it("verifies ALLOW, HOLD, and DENY artifacts offline for any CAIP-2 network and asset", async () => {
    const { jwks, signArtifact } = makeSigner();
    for (const decision of ["ALLOW", "HOLD", "DENY"] as const) {
      const artifact = signArtifact({
        decision,
        intent: {
          resource: "https://api.seller.example/paid",
          network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
          asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
          payTo: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
          maxAmount: "1000000",
        },
      });
      await expect(verifyLiabilityArtifact(artifact, { jwks, now: 1_800_000_100 })).resolves.toEqual({
        valid: true,
        signatureValid: true,
        expired: false,
        decision,
        reasonCodes: artifact.reasonCodes,
        intent: artifact.intent,
        evidenceDigest: artifact.evidenceDigest,
        keyId: "v8clr_test_key",
      });
    }
  });

  it("returns valid false for a tampered field without throwing", async () => {
    const { jwks, signArtifact } = makeSigner();
    const artifact = signArtifact();
    const tampered = { ...artifact, intent: { ...artifact.intent, maxAmount: "5001" } };
    const result = await verifyLiabilityArtifact(tampered, { jwks, now: 1_800_000_100 });
    expect(result.valid).toBe(false);
    expect(result.signatureValid).toBe(false);
    expect(result.error).toBe("invalid_signature");
    expect(result.decision).toBe("ALLOW");

    const tamperedDecision = { ...artifact, decision: "DENY" as const };
    const decisionResult = await verifyLiabilityArtifact(tamperedDecision, { jwks, now: 1_800_000_100 });
    expect(decisionResult.valid).toBe(false);
    expect(decisionResult.signatureValid).toBe(false);

    await expect(verifyLiabilityArtifact(null, { jwks })).resolves.toMatchObject({
      valid: false,
      error: "invalid_shape",
    });
  });

  it("reports expired artifacts and rejects unknown key ids", async () => {
    const { jwks, signArtifact } = makeSigner();
    const artifact = signArtifact();
    const expired = await verifyLiabilityArtifact(artifact, { jwks, now: artifact.expiresAtUnix });
    expect(expired).toMatchObject({
      valid: false,
      signatureValid: true,
      expired: true,
      error: "expired",
      decision: "ALLOW",
    });

    const unknown = await verifyLiabilityArtifact(
      { ...artifact, keyId: "missing_key" },
      { jwks, now: 1_800_000_100 },
    );
    expect(unknown).toMatchObject({
      valid: false,
      signatureValid: false,
      error: "key_not_found",
    });
  });

  it("fetches the default public JWKS when none is supplied", async () => {
    const { jwks, signArtifact } = makeSigner();
    const artifact = signArtifact();
    let requestedUrl = "";
    const fetchImpl = (async (input: RequestInfo | URL) => {
      requestedUrl = String(input);
      return new Response(JSON.stringify(jwks), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;

    const result = await verifyLiabilityArtifact(artifact, {
      fetch: fetchImpl,
      now: 1_800_000_100,
    });
    expect(requestedUrl).toBe(DEFAULT_LIABILITY_JWKS_URL);
    expect(result.valid).toBe(true);
    expect(result.decision).toBe("ALLOW");
  });

  it("returns a structured failure when JWKS retrieval fails or times out", async () => {
    const { signArtifact } = makeSigner();
    const artifact = signArtifact();
    const failingFetch = (async () => new Response("offline", { status: 503 })) as typeof fetch;
    const failed = await verifyLiabilityArtifact(artifact, {
      fetch: failingFetch,
      now: 1_800_000_100,
    });
    expect(failed).toMatchObject({ valid: false, error: "jwks_unavailable" });

    const hangingFetch = (() => new Promise<Response>(() => {})) as typeof fetch;
    const timedOut = await verifyLiabilityArtifact(artifact, {
      fetch: hangingFetch,
      timeoutMs: 20,
      now: 1_800_000_100,
    });
    expect(timedOut).toMatchObject({ valid: false, error: "jwks_unavailable" });
  });
});
