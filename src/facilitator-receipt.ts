import {
  PRECHECK_EXTENSION_KEY,
  createPrecheckGate,
  type PrecheckFacilitatorLike,
  type PrecheckGate,
  type PrecheckGateDecision,
  type PrecheckGateOptions,
  type PrecheckHookContext,
} from "./precheck-gate.js";

/**
 * Facilitator-side receipt-first verifier. Wraps the offline precheck gate so an
 * x402 facilitator can verify the Mode 1 receipt attached to a payment before
 * verify and settle, and expose the same hooks on its instance.
 */

export type FacilitatorReceiptVerifierOptions = PrecheckGateOptions;

export interface FacilitatorReceiptVerifier extends PrecheckGate {
  verify: (context: PrecheckHookContext) => Promise<PrecheckGateDecision>;
}

function verifierError(options: unknown): PrecheckGateDecision {
  let shadow = false;
  try {
    shadow = Boolean(options) && (options as PrecheckGateOptions).mode === "shadow";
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
    error: "facilitator receipt verifier error",
  };
}

/** Create a facilitator receipt verifier with `verify`, `check` and the x402 hook methods. */
export function createFacilitatorReceiptVerifier(
  options: FacilitatorReceiptVerifierOptions = {}
): FacilitatorReceiptVerifier {
  const gate = createPrecheckGate(options);
  return {
    ...gate,
    verify: async (context) => {
      try {
        return await gate.check(context);
      } catch {
        return verifierError(options);
      }
    },
  };
}

/** Verify one facilitator hook context directly. Never throws. */
export async function verifyFacilitatorReceipt(
  context: unknown,
  options: FacilitatorReceiptVerifierOptions = {}
): Promise<PrecheckGateDecision> {
  try {
    return await createPrecheckGate(options).check(context as PrecheckHookContext);
  } catch {
    return verifierError(options);
  }
}

/**
 * Register the `precheck` extension and attach before-verify and before-settle
 * receipt hooks to an x402 facilitator. Returns the same facilitator with
 * `valid8ReceiptVerifier` and `precheckGate` attached when assignable.
 */
export function attachFacilitatorReceiptVerifier<T extends PrecheckFacilitatorLike>(
  facilitator: T,
  options: FacilitatorReceiptVerifierOptions = {}
): T & {
  valid8ReceiptVerifier: FacilitatorReceiptVerifier;
  precheckGate: FacilitatorReceiptVerifier;
} {
  const verifier = createFacilitatorReceiptVerifier(options);
  try {
    const register = facilitator ? (facilitator as PrecheckFacilitatorLike).registerExtension : undefined;
    if (typeof register === "function") register.call(facilitator, { key: PRECHECK_EXTENSION_KEY });
  } catch {
    // A throwing proxy or getter must not throw from attach.
  }
  try {
    const verifyHook = facilitator ? (facilitator as PrecheckFacilitatorLike).onBeforeVerify : undefined;
    if (typeof verifyHook === "function") verifyHook.call(facilitator, verifier.onBeforeVerify);
  } catch {
    // A throwing proxy or getter must not throw from attach.
  }
  try {
    const settleHook = facilitator ? (facilitator as PrecheckFacilitatorLike).onBeforeSettle : undefined;
    if (typeof settleHook === "function") settleHook.call(facilitator, verifier.onBeforeSettle);
  } catch {
    // A throwing proxy or getter must not throw from attach.
  }
  try {
    Object.assign(facilitator as object, {
      valid8ReceiptVerifier: verifier,
      precheckGate: verifier,
    });
  } catch {
    // A frozen or proxy facilitator still gets any hooks registered above.
  }
  return facilitator as T & {
    valid8ReceiptVerifier: FacilitatorReceiptVerifier;
    precheckGate: FacilitatorReceiptVerifier;
  };
}
