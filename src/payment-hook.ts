import {
  createFacilitatorCircuitBreaker,
  type FacilitatorCircuitBreakerResult,
  type FacilitatorCircuitBreakerOptions,
} from "./facilitator.js";

/** Minimal shape of an @x402/core x402Client (2.35.0+) that exposes client hooks. */
export interface Valid8HookClient {
  onBeforePaymentCreation(
    hook: (context: unknown) => Promise<void | { abort: true; reason: string }>
  ): unknown;
}

export interface WithValid8Options extends FacilitatorCircuitBreakerOptions {
  /**
   * Enforcement mode. Default is failOpen (informational): a failed or blocked
   * check does not abort payment creation. Set failClosed: true (or failOpen: false)
   * to make the hook return { abort: true, reason } and stop payment creation.
   */
  failClosed?: boolean;
  /** Optional pinned agent id, or a resolver from the payment-creation context. */
  agentId?: string | number | bigint;
  getAgentId?: (context: unknown) => string | number | bigint | undefined;
  /** Called with every decision. Never contains secrets. */
  onDecision?: (decision: FacilitatorCircuitBreakerResult) => void;
}

export interface Valid8HookDecision extends FacilitatorCircuitBreakerResult {
  abort: boolean;
  mode: "fail_open" | "fail_closed";
}

function readRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function contextFacts(context: unknown): {
  endpointUrl?: string;
  payTo?: string;
  network?: string;
  agentId?: string;
} {
  const root = readRecord(context);
  const requirements = readRecord(root.selectedRequirements);
  const paymentRequired = readRecord(root.paymentRequired);
  const accepts = Array.isArray(paymentRequired.accepts) ? paymentRequired.accepts : [];
  const first = readRecord(accepts[0]);
  const pick = (key: string): string | undefined => {
    for (const source of [requirements, paymentRequired, first]) {
      const value = source[key];
      if (typeof value === "string" && value.trim()) return value.trim();
    }
    return undefined;
  };
  const agent = pick("agentId") ?? pick("agent_id");
  return {
    endpointUrl: pick("resource") ?? pick("resourceUrl") ?? pick("url"),
    payTo: pick("payTo") ?? pick("pay_to"),
    network: pick("network"),
    agentId: agent && /^\d+$/.test(agent) ? agent : undefined,
  };
}

/**
 * Register a Valid8 pre-payment check on an @x402/core x402Client through
 * onBeforePaymentCreation. In @x402/core 2.35.0+ returning { abort: true, reason }
 * stops payment creation before the buyer signs. The helper always returns the
 * decision so a caller on older clients can enforce it directly.
 */
export function withValid8<T extends Valid8HookClient>(
  client: T,
  options: WithValid8Options = {}
): { client: T; lastDecision: () => Valid8HookDecision | null; check: (context: unknown) => Promise<Valid8HookDecision> } {
  const mode: "fail_open" | "fail_closed" = options.failClosed === true || options.failOpen === false ? "fail_closed" : "fail_open";
  const breaker = createFacilitatorCircuitBreaker({
    ...options,
    failOpen: mode === "fail_open",
  });
  let last: Valid8HookDecision | null = null;

  async function check(context: unknown): Promise<Valid8HookDecision> {
    const facts = contextFacts(context);
    const resolvedAgentId = options.getAgentId?.(context) ?? options.agentId ?? facts.agentId;
    let result: FacilitatorCircuitBreakerResult;
    try {
      result = await breaker.checkBeforeSettle({
        agentId: resolvedAgentId,
        payTo: facts.payTo,
        endpointUrl: facts.endpointUrl,
        network: facts.network,
      });
    } catch {
      result = {
        allowed: mode === "fail_open",
        reason: "health_unavailable",
        checkedAt: new Date((options.now ?? Date.now)()).toISOString(),
        cached: false,
      };
    }
    const decision: Valid8HookDecision = {
      ...result,
      abort: mode === "fail_closed" && !result.allowed,
      mode,
    };
    last = decision;
    options.onDecision?.(decision);
    return decision;
  }

  client.onBeforePaymentCreation(async (context: unknown) => {
    const decision = await check(context);
    if (decision.abort) return { abort: true as const, reason: `valid8_${decision.reason}` };
    return undefined;
  });

  return { client, lastDecision: () => last, check };
}
