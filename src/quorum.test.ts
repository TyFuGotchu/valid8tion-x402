import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { canonicalizeJcs } from "./receipt-first-v2.js";
import {
  QUORUM_VERSION,
  computeQuorumArtifactHash,
  fetchQuorumBundle,
  verifyQuorumBundle,
  type Valid8QuorumBundle,
  type Valid8QuorumSignature,
  type Valid8WitnessRecord,
} from "./quorum.js";

interface TestKey {
  privateKey: KeyObject;
  publicKey: string;
}

function makeKey(): TestKey {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" }) as { x: string };
  return { privateKey, publicKey: jwk.x };
}

function unsignedArtifact(artifactId = "v8liab_quorum_test") {
  return {
    schemaVersion: "valid8.liability.v1",
    artifactId,
    issuedAt: "2026-12-28T00:00:00.000Z",
    issuedAtUnix: 1798416000,
    expiresAt: "2026-12-28T00:05:00.000Z",
    expiresAtUnix: 1798416300,
    issuer: "https://valid8tion.xyz",
    keyId: "v8clr_070800ab3b1ac135",
    decision: "ALLOW",
    reasonCodes: ["not_detected"],
    intent: {
      asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      maxAmount: "50000",
      network: "eip155:8453",
      payTo: "0x2222222222222222222222222222222222222222",
      resource: "https://seller.example/api/paid",
    },
    policyVersion: "sha256:test",
    evidenceDigest: `sha256:${"a".repeat(64)}`,
  };
}

function signArtifact(artifact: Record<string, unknown>, key: KeyObject): string {
  const { signature: _signature, ...unsigned } = artifact;
  return cryptoSign(null, Buffer.from(canonicalizeJcs(unsigned), "utf8"), key).toString("base64url");
}

function witness(id: string, key: TestKey, status = "active"): Valid8WitnessRecord {
  return {
    witnessId: id,
    kid: id,
    publicKeyBase64Url: key.publicKey,
    algorithm: "Ed25519",
    tier: "genesis",
    status,
  };
}

function signatureFor(id: string, artifact: Record<string, unknown>, key: TestKey): Valid8QuorumSignature {
  return {
    witnessId: id,
    kid: id,
    algorithm: "Ed25519",
    signatureBase64Url: signArtifact(artifact, key.privateKey),
    signedAt: "2026-12-28T00:00:01.000Z",
  };
}

function bundle(options: {
  artifact?: Record<string, unknown>;
  signatures: Valid8QuorumSignature[];
  threshold?: number;
  artifactHash?: string;
}): Valid8QuorumBundle {
  const artifact = options.artifact ?? unsignedArtifact();
  return {
    version: QUORUM_VERSION,
    decisionId: String(artifact.artifactId ?? "v8liab_quorum_test"),
    artifactHash: options.artifactHash ?? computeQuorumArtifactHash(artifact)!,
    artifact,
    threshold: options.threshold ?? 1,
    signaturesCount: options.signatures.length,
    quorumMet: false,
    signatures: options.signatures,
  };
}

describe("valid8.quorum.v1 offline verification", () => {
  it("accepts a valid 1-of-1 bundle", () => {
    const k1 = makeKey();
    const a = unsignedArtifact();
    const result = verifyQuorumBundle(
      bundle({ artifact: a, signatures: [signatureFor("w1", a, k1)], threshold: 1 }),
      { witnessQuorum: { activeWitnesses: [witness("w1", k1)] } }
    );
    expect(result.valid).toBe(true);
    expect(result.quorumMet).toBe(true);
    expect(result.validSignaturesCount).toBe(1);
    expect(result.requiredThreshold).toBe(1);
    expect(result.verifiedWitnessIds).toEqual(["w1"]);
    expect(result.rejectedSignatures).toEqual([]);
  });

  it("accepts a valid 2-of-3 bundle", () => {
    const keys = [makeKey(), makeKey(), makeKey()];
    const witnesses = keys.map((key, index) => witness(`w${index + 1}`, key));
    const a = unsignedArtifact("v8liab_two_of_three");
    const result = verifyQuorumBundle(
      bundle({
        artifact: a,
        threshold: 2,
        signatures: [signatureFor("w1", a, keys[0]), signatureFor("w3", a, keys[2])],
      }),
      witnesses
    );
    expect(result.valid).toBe(true);
    expect(result.quorumMet).toBe(true);
    expect(result.validSignaturesCount).toBe(2);
    expect(result.verifiedWitnessIds).toEqual(["w1", "w3"]);
  });

  it("accepts a valid 3-of-3 bundle", () => {
    const keys = [makeKey(), makeKey(), makeKey()];
    const witnesses = keys.map((key, index) => witness(`w${index + 1}`, key));
    const a = unsignedArtifact("v8liab_three_of_three");
    const result = verifyQuorumBundle(
      bundle({
        artifact: a,
        threshold: 3,
        signatures: keys.map((key, index) => signatureFor(`w${index + 1}`, a, key)),
      }),
      witnesses
    );
    expect(result.valid).toBe(true);
    expect(result.validSignaturesCount).toBe(3);
    expect(result.requiredThreshold).toBe(3);
  });

  it("reports insufficient quorum when only k-1 signatures verify", () => {
    const keys = [makeKey(), makeKey(), makeKey()];
    const witnesses = keys.map((key, index) => witness(`w${index + 1}`, key));
    const a = unsignedArtifact("v8liab_insufficient");
    const result = verifyQuorumBundle(
      bundle({ artifact: a, threshold: 2, signatures: [signatureFor("w1", a, keys[0])] }),
      witnesses
    );
    expect(result.valid).toBe(false);
    expect(result.quorumMet).toBe(false);
    expect(result.validSignaturesCount).toBe(1);
    expect(result.requiredThreshold).toBe(2);
  });

  it("counts a replayed duplicate witnessId at most once", () => {
    const k1 = makeKey();
    const a = unsignedArtifact("v8liab_duplicate_id");
    const sig = signatureFor("w1", a, k1);
    const result = verifyQuorumBundle(
      bundle({ artifact: a, threshold: 2, signatures: [sig, { ...sig }] }),
      [witness("w1", k1)]
    );
    expect(result.valid).toBe(false);
    expect(result.validSignaturesCount).toBe(1);
    expect(result.rejectedSignatures).toEqual([
      { witnessId: "w1", kid: "w1", reason: "duplicate_witness" },
    ]);
  });

  it("counts the same Ed25519 public key under two witnessIds at most once", () => {
    const k1 = makeKey();
    const a = unsignedArtifact("v8liab_duplicate_key");
    const witnesses = [witness("w1", k1), witness("w2", k1)];
    const result = verifyQuorumBundle(
      bundle({
        artifact: a,
        threshold: 2,
        signatures: [signatureFor("w1", a, k1), signatureFor("w2", a, k1)],
      }),
      witnesses
    );
    expect(result.valid).toBe(false);
    expect(result.validSignaturesCount).toBe(1);
    expect(result.rejectedSignatures.some((item) => item.reason === "duplicate_public_key")).toBe(true);
  });

  it("rejects a tampered artifact payload after signing", () => {
    const k1 = makeKey();
    const a = unsignedArtifact("v8liab_tampered");
    const b = bundle({ artifact: a, threshold: 1, signatures: [signatureFor("w1", a, k1)] });
    const tampered = { ...b, artifact: { ...a, decision: "DENY" } };
    const result = verifyQuorumBundle(tampered, [witness("w1", k1)]);
    expect(result.valid).toBe(false);
    expect(result.quorumMet).toBe(false);
    expect(result.error).toBe("artifact_hash_mismatch");
  });

  it("rejects revoked and suspended witnesses", () => {
    const k1 = makeKey();
    const k2 = makeKey();
    const a = unsignedArtifact("v8liab_inactive");
    const result = verifyQuorumBundle(
      bundle({
        artifact: a,
        threshold: 2,
        signatures: [signatureFor("w1", a, k1), signatureFor("w2", a, k2)],
      }),
      [witness("w1", k1, "revoked"), witness("w2", k2, "suspended")]
    );
    expect(result.valid).toBe(false);
    expect(result.validSignaturesCount).toBe(0);
    expect(result.rejectedSignatures.map((item) => item.reason)).toEqual([
      "witness_not_active",
      "witness_not_active",
    ]);
  });

  it("rejects an unknown witness kid", () => {
    const k1 = makeKey();
    const a = unsignedArtifact("v8liab_unknown");
    const result = verifyQuorumBundle(
      bundle({ artifact: a, threshold: 1, signatures: [signatureFor("unknown_witness", a, k1)] }),
      [witness("w1", k1)]
    );
    expect(result.valid).toBe(false);
    expect(result.validSignaturesCount).toBe(0);
    expect(result.rejectedSignatures[0]).toMatchObject({ reason: "unknown_witness" });
  });

  it("never trusts a caller-supplied public key over the active registry", () => {
    const k1 = makeKey();
    const attacker = makeKey();
    const a = unsignedArtifact("v8liab_key_override");
    const sig = signatureFor("w1", a, k1);
    const result = verifyQuorumBundle(
      bundle({
        artifact: a,
        threshold: 1,
        signatures: [{ ...sig, publicKeyBase64Url: attacker.publicKey }],
      }),
      [witness("w1", k1)]
    );
    expect(result.valid).toBe(false);
    expect(result.rejectedSignatures[0]).toMatchObject({ reason: "public_key_mismatch" });
  });

  it("enforces minThreshold above the bundle threshold", () => {
    const keys = [makeKey(), makeKey()];
    const witnesses = keys.map((key, index) => witness(`w${index + 1}`, key));
    const a = unsignedArtifact("v8liab_min_threshold");
    const result = verifyQuorumBundle(
      bundle({ artifact: a, threshold: 1, signatures: [signatureFor("w1", a, keys[0])] }),
      witnesses,
      { minThreshold: 2 }
    );
    expect(result.valid).toBe(false);
    expect(result.requiredThreshold).toBe(2);
  });

  it("computes sha256 over RFC 8785 JCS canonical unsigned payload", () => {
    const artifact = { ...unsignedArtifact("v8liab_hash"), signature: "ignored" };
    const expected = `sha256:${createHash("sha256")
      .update(canonicalizeJcs(unsignedArtifact("v8liab_hash")), "utf8")
      .digest("hex")}`;
    expect(computeQuorumArtifactHash(artifact)).toBe(expected);
  });

  it("includes an own __proto__ artifact field in the JCS artifact hash and signature", () => {
    const k1 = makeKey();
    const artifact: Record<string, unknown> = unsignedArtifact("v8liab_proto");
    Object.defineProperty(artifact, "__proto__", {
      value: { own: true },
      enumerable: true,
      writable: true,
      configurable: true,
    });
    const { signature: _signature, ...unsigned } = artifact;
    const expected = `sha256:${createHash("sha256")
      .update(canonicalizeJcs(unsigned), "utf8")
      .digest("hex")}`;
    expect(computeQuorumArtifactHash(artifact)).toBe(expected);
    expect(canonicalizeJcs(unsigned)).toContain('"__proto__"');
    const signature = signatureFor("w1", artifact, k1);
    const makeBundle = (artifactValue: Record<string, unknown>) => ({
      version: QUORUM_VERSION,
      decisionId: "v8liab_proto",
      artifactHash: expected,
      artifact: artifactValue,
      threshold: 1,
      signatures: [signature],
    });
    const valid = verifyQuorumBundle(makeBundle(artifact), [witness("w1", k1)]);
    expect(valid.valid).toBe(true);
    expect(valid.validSignaturesCount).toBe(1);

    const tampered: Record<string, unknown> = {};
    for (const key of Object.keys(artifact)) {
      Object.defineProperty(tampered, key, {
        value: artifact[key],
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    Object.defineProperty(tampered, "__proto__", {
      value: { changed: true },
      enumerable: true,
      writable: true,
      configurable: true,
    });
    const bad = verifyQuorumBundle(makeBundle(tampered), [witness("w1", k1)]);
    expect(bad.error).toBe("artifact_hash_mismatch");
  });

  it("fetchQuorumBundle reads the public endpoint and throws on non-200", async () => {
    const a = unsignedArtifact("v8liab_fetch");
    const k1 = makeKey();
    const payload = bundle({ artifact: a, threshold: 1, signatures: [signatureFor("w1", a, k1)] });
    const ok = await fetchQuorumBundle("v8liab_fetch", "https://example.test/", async (url) => {
      expect(String(url)).toBe("https://example.test/api/network/quorum/v8liab_fetch");
      return new Response(JSON.stringify(payload), { status: 200 });
    });
    expect(ok.decisionId).toBe("v8liab_fetch");
    await expect(
      fetchQuorumBundle("missing", "https://example.test", async () => new Response("{}", { status: 404 }))
    ).rejects.toThrow("quorum_bundle_unavailable:404");
  });
});
