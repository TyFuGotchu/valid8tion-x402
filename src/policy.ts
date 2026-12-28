/**
 * Valid8 policy wrapper and adapter interfaces.
 * Adapters below are interface-only documentation of where a wallet or policy
 * engine can call Valid8. No vendor integration is live or claimed.
 */

export type ProtectedAction = "transfer" | "approve" | "swap" | "x402";

export interface PolicyVeaRequest {
  action: ProtectedAction;
  account: string;
  agent: string;
  target: string;
  token: string;
  calldataHash: string;
  policyHash: string;
  evidenceRoot: string;
  maxAmount: string;
  operationId: string;
  /** Full ordered batch hash when the action is a batch. */
  batchSize?: number;
}

export interface PolicyVeaResponse {
  authorization: Record<string, unknown>;
  signature: string;
}

/** Caller-supplied VEA provider, for example the internal free Valid8 issuance step. */
export interface Valid8PolicyProvider {
  requestVea(input: PolicyVeaRequest): Promise<PolicyVeaResponse>;
  verifyVea(input: PolicyVeaRequest & PolicyVeaResponse): Promise<{ valid: boolean; reason?: string }>;
}

export interface Valid8PolicyConfig {
  /** Required policies fail closed. Informational policies may fail open when verification is unavailable. */
  required: boolean;
  policyHash: string;
  /** Optional local policy check on the request before requesting a VEA. */
  check?: (input: PolicyVeaRequest) => Promise<{ allow: boolean; reason?: string }>;
}

export interface Valid8PolicyDecision {
  allowed: boolean;
  enforced: boolean;
  reason: string;
  vea?: PolicyVeaResponse;
}

export interface WithValid8PolicyOptions {
  wallet: { address: string };
  policy: Valid8PolicyConfig;
  provider?: Valid8PolicyProvider;
}

export interface Valid8PolicyWrapper {
  /** Requests and verifies a VEA before the protected action is signed. */
  authorize(input: PolicyVeaRequest): Promise<Valid8PolicyDecision>;
  /** Runs a protected action only after authorization. Refuses on required deny or verification failure. */
  run<T>(input: PolicyVeaRequest, action: (decision: Valid8PolicyDecision) => Promise<T>): Promise<T>;
}

/**
 * Policy wrapper for transfer, approve, swap, and x402 actions.
 * A required policy that denies, fails, or cannot verify refuses to proceed.
 * An informational policy may fail open only when the provider or verification
 * is unavailable; an explicit local deny still refuses.
 */
export function withValid8Policy(options: WithValid8PolicyOptions): Valid8PolicyWrapper {
  if (!/^0x[0-9a-fA-F]{40}$/.test(options.wallet.address)) {
    throw new Error("valid8_policy_wallet_required");
  }
  const required = options.policy.required === true;

  async function authorize(input: PolicyVeaRequest): Promise<Valid8PolicyDecision> {
    if (!["transfer", "approve", "swap", "x402"].includes(input.action)) {
      return { allowed: false, enforced: required, reason: "unsupported_action" };
    }
    if (input.account.toLowerCase() !== options.wallet.address.toLowerCase()) {
      return { allowed: false, enforced: required, reason: "account_mismatch" };
    }
    if (input.policyHash.toLowerCase() !== options.policy.policyHash.toLowerCase()) {
      return { allowed: false, enforced: required, reason: "policy_hash_mismatch" };
    }
    if (options.policy.check) {
      try {
        const local = await options.policy.check(input);
        if (!local.allow) {
          return { allowed: false, enforced: required, reason: local.reason ?? "policy_denied" };
        }
      } catch {
        if (required) return { allowed: false, enforced: true, reason: "policy_unavailable" };
      }
    }
    if (!options.provider) {
      return required
        ? { allowed: false, enforced: true, reason: "vea_provider_unavailable" }
        : { allowed: true, enforced: false, reason: "informational_fail_open" };
    }
    try {
      const vea = await options.provider.requestVea(input);
      const verification = await options.provider.verifyVea({ ...input, ...vea });
      if (!verification.valid) {
        return required
          ? { allowed: false, enforced: true, reason: verification.reason ?? "verification_failed" }
          : { allowed: true, enforced: false, reason: "informational_verification_unavailable", vea };
      }
      return { allowed: true, enforced: required, reason: "authorized", vea };
    } catch {
      return required
        ? { allowed: false, enforced: true, reason: "vea_unavailable" }
        : { allowed: true, enforced: false, reason: "informational_fail_open" };
    }
  }

  async function run<T>(input: PolicyVeaRequest, action: (decision: Valid8PolicyDecision) => Promise<T>): Promise<T> {
    const decision = await authorize(input);
    if (!decision.allowed) {
      throw new Error(`valid8_policy_refused:${decision.reason}`);
    }
    return action(decision);
  }

  return { authorize, run };
}

/* ------------------------------------------------------------------ *
 * Adapter interfaces only. No vendor integration is live.
 * ------------------------------------------------------------------ */

/**
 * ZeroDev permission plugin adapter: call authorize() in a permission validator
 * before the plugin signs the user operation. It can request a VEA over HTTP.
 */
export interface ZeroDevPermissionAdapter {
  validatePermission(input: PolicyVeaRequest): Promise<Valid8PolicyDecision>;
}

/**
 * Safe Guard adapter: a Safe Guard executes onchain and cannot call HTTP.
 * It verifies pre-signed evidence (VEA, evidenceRoot) passed in calldata or
 * attached to the Safe transaction; it does not fetch a VEA itself.
 */
export interface SafeGuardAdapter {
  verifyPreSignedEvidence(input: {
    authorization: Record<string, unknown>;
    signature: string;
    expected: PolicyVeaRequest;
  }): Promise<{ valid: boolean; reason?: string }>;
}

/**
 * Privy policy-side check adapter: run authorize() in the policy check path
 * before Privy signs or sends the transaction. The provider is called from the
 * policy evaluation step, not from the wallet itself.
 */
export interface PrivyPolicyAdapter {
  evaluatePolicy(input: PolicyVeaRequest): Promise<{ allow: boolean; reason?: string; vea?: PolicyVeaResponse }>;
}

/**
 * Turnkey sidecar adapter: ordinary Turnkey policies inspect transaction fields,
 * not raw ERC-4337 user-operation hashes. A separate sidecar must reconstruct
 * and verify the VEA against the decoded operation before Turnkey approves it.
 */
export interface TurnkeySidecarAdapter {
  verifyUserOperationEvidence(input: {
    operation: Record<string, unknown>;
    authorization: Record<string, unknown>;
    signature: string;
  }): Promise<{ valid: boolean; reason?: string }>;
}
