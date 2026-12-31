/**
 * Unsigned call plan guard, matching the site's calls[] plan check.
 *
 * Use this for Base Earn API vault deposit plans and 0x Swap API plans before
 * signing. It reports per-call findings and checks that the Builder Code suffix
 * carries bc_32m3uifx exactly once across the plan.
 */
import { countBuilderCodeSuffix, HIRE_BUILDER_CODE_DATA_SUFFIX } from "./live-record.js";

export const PLAN_GUARD_FINDING_CODES = [
  "PLAN_EMPTY",
  "PLAN_TOO_LARGE",
  "PLAN_NESTING_TOO_DEEP",
  "CALL_MALFORMED",
  "CALL_TARGET_INVALID",
  "CALL_TARGET_NOT_ALLOWED",
  "CALL_DATA_INVALID",
  "CALL_DELEGATECALL_BLOCKED",
  "CALL_SELECTOR_UNRECOGNIZED",
  "CALL_ASSET_NOT_ALLOWED",
  "CALL_AMOUNT_EXCEEDS_CAP",
  "CALL_SPENDER_NOT_ALLOWED",
  "APPROVAL_MALFORMED",
  "APPROVAL_SPENDER_NOT_ALLOWED",
  "APPROVAL_UNLIMITED",
  "APPROVAL_EXCEEDS_CAP",
  "DATA_SUFFIX_INVALID",
  "DATA_SUFFIX_DUPLICATED",
  "DATA_SUFFIX_MISSING",
] as const;

export type PlanGuardFindingCode = (typeof PLAN_GUARD_FINDING_CODES)[number];

export interface PlanCall {
  to?: string;
  data?: string;
  value?: string;
  from?: string;
  [key: string]: unknown;
}

export interface UnsignedCallPlan {
  calls?: PlanCall[];
  chainId?: number;
  [key: string]: unknown;
}

export interface CallPlanPolicy {
  allowedTargets?: string[];
  allowedAssets?: string[];
  allowedSpenders?: string[];
  /** Decimal base-unit cap for approvals and transfers. */
  maxAmount?: string | number;
  maxCalls?: number;
  maxNestingDepth?: number;
  /** Optional allowlist of 4-byte selectors. */
  allowedSelectors?: string[];
}

export interface CallPlanFinding {
  index: number;
  code: PlanGuardFindingCode;
  message: string;
}

export interface CallPlanEvaluation {
  ok: boolean;
  findings: CallPlanFinding[];
  builderCodeSuffix: {
    count: number;
    occurrences: number[];
    valid: boolean;
    expected: typeof HIRE_BUILDER_CODE_DATA_SUFFIX;
  };
  calls: number;
}

const MAX_CALLS = 50;
const MAX_NESTING = 2;
const MAX_UINT256 = (1n << 256n) - 1n;
const APPROVE_SELECTOR = "0x095ea7b3";
const SET_APPROVAL_FOR_ALL_SELECTOR = "0xa22cb465";
const DELEGATECALL_SELECTOR = "0x5c60da1b";
const KNOWN_SELECTORS = new Set([
  APPROVE_SELECTOR,
  SET_APPROVAL_FOR_ALL_SELECTOR,
  "0xa9059cbb", // transfer
  "0x23b872dd", // transferFrom
  "0xd0e30db0", // deposit
  "0x2e1a7d4d", // withdraw
  "0x6e553f65", // deposit(uint256,address)
  "0xba087652", // redeem(uint256,address,address)
  "0xb460af94", // withdraw(uint256,address,address)
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function isAddress(value: unknown): value is string {
  return typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value);
}

function isHex(value: unknown): value is string {
  return typeof value === "string" && /^0x[0-9a-fA-F]*$/.test(value) && value.length % 2 === 0;
}

function toBigInt(value: unknown): bigint | null {
  if (typeof value === "bigint") return value >= 0n ? value : null;
  if (typeof value === "number") return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null;
  if (typeof value === "string" && /^(0|[1-9]\d{0,77})$/.test(value)) return BigInt(value);
  return null;
}

function lowerList(list: unknown): string[] {
  return Array.isArray(list) ? list.filter((entry): entry is string => typeof entry === "string").map((entry) => entry.toLowerCase()) : [];
}

function wordAt(data: string, index: number): string | null {
  const start = 10 + index * 64;
  const end = start + 64;
  return data.length >= end ? data.slice(start, end) : null;
}

function addressFromWord(word: string): string | null {
  if (!/^0{24}[0-9a-fA-F]{40}$/.test(word)) return null;
  return `0x${word.slice(24).toLowerCase()}`;
}

/**
 * Evaluate an unsigned calls[] plan against site-equivalent rules.
 * Never throws for malformed plans: malformed inputs produce findings.
 */
export function evaluateCallPlan(plan: UnsignedCallPlan | PlanCall[] | null | undefined, policy: CallPlanPolicy = {}): CallPlanEvaluation {
  const findings: CallPlanFinding[] = [];
  const add = (index: number, code: PlanGuardFindingCode, message: string) => findings.push({ index, code, message });
  const calls = Array.isArray(plan) ? plan : isRecord(plan) && Array.isArray(plan.calls) ? plan.calls : [];
  const totalRaw = Array.isArray(plan) ? plan.length : isRecord(plan) && Array.isArray(plan.calls) ? plan.calls.length : 0;
  const maxCalls = typeof policy.maxCalls === "number" && Number.isInteger(policy.maxCalls) && policy.maxCalls > 0 ? Math.min(policy.maxCalls, MAX_CALLS) : MAX_CALLS;
  const maxNesting = typeof policy.maxNestingDepth === "number" && Number.isInteger(policy.maxNestingDepth) && policy.maxNestingDepth >= 0 ? Math.min(policy.maxNestingDepth, MAX_NESTING) : MAX_NESTING;
  const allowedTargets = lowerList(policy.allowedTargets);
  const allowedAssets = lowerList(policy.allowedAssets);
  const allowedSpenders = lowerList(policy.allowedSpenders);
  const allowedSelectors = lowerList(policy.allowedSelectors);
  const maxAmount = toBigInt(policy.maxAmount);

  let occurrences = 0;
  let invalidSuffix = false;
  const occurrenceIndexes: number[] = [];

  if (totalRaw === 0) add(-1, "PLAN_EMPTY", "The plan has no calls.");
  if (totalRaw > maxCalls) add(-1, "PLAN_TOO_LARGE", `The plan has ${totalRaw} calls; the limit is ${maxCalls}.`);

  const visit = (raw: unknown, index: number, depth: number) => {
    if (depth > maxNesting) {
      add(index, "PLAN_NESTING_TOO_DEEP", "Nested calls exceed the allowed depth.");
      return;
    }
    if (!isRecord(raw)) {
      add(index, "CALL_MALFORMED", "Each call must be an object.");
      return;
    }
    if (Array.isArray(raw.calls) || isRecord(raw.calls)) {
      add(index, "PLAN_NESTING_TOO_DEEP", "Nested calls are not allowed in this plan.");
      return;
    }
    if (!isAddress(raw.to)) {
      add(index, "CALL_TARGET_INVALID", "The call target is not a 0x address.");
    } else if (allowedTargets.length > 0 && !allowedTargets.includes(raw.to.toLowerCase())) {
      add(index, "CALL_TARGET_NOT_ALLOWED", "The call target is not in the allowed target list.");
    }
    if (raw.value !== undefined && toBigInt(raw.value) === null) {
      add(index, "CALL_MALFORMED", "The call value must be a non-negative whole integer.");
    }
    if (!isHex(raw.data)) {
      add(index, "CALL_DATA_INVALID", "The call data must be even-length 0x hex.");
      return;
    }
    const data = raw.data;
    if (data.length < 10) {
      add(index, "CALL_DATA_INVALID", "The call data is shorter than a selector.");
      return;
    }
    const selector = data.slice(0, 10).toLowerCase();
    const hasSuffix = countBuilderCodeSuffix(data);
    if (hasSuffix > 0) {
      occurrences += 1;
      occurrenceIndexes.push(index);
      if (hasSuffix > 1) add(index, "DATA_SUFFIX_DUPLICATED", "The Builder Code suffix appears more than once.");
      const suffixHex = HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
      const body = data.slice(2, -suffixHex.length).toLowerCase();
      if (hasSuffix === 1 && data.toLowerCase().endsWith(suffixHex) && !body.endsWith("8021")) {
        // The suffix is present; the trailing 8021 marker is part of the suffix bytes.
      }
      if (!data.toLowerCase().endsWith(HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase()) && hasSuffix === 1) {
        invalidSuffix = true;
      }
    }
    const body = hasSuffix >= 1 ? data.slice(0, data.length - HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).length) : data;
    if (selector === DELEGATECALL_SELECTOR) {
      add(index, "CALL_DELEGATECALL_BLOCKED", "Delegatecall selectors are not allowed.");
    }
    if (allowedSelectors.length > 0 && !allowedSelectors.includes(selector)) {
      add(index, "CALL_SELECTOR_UNRECOGNIZED", "The call selector is not in the allowed selector list.");
    } else if (allowedSelectors.length === 0 && !KNOWN_SELECTORS.has(selector) && selector !== DELEGATECALL_SELECTOR) {
      add(index, "CALL_SELECTOR_UNRECOGNIZED", "The call selector is not recognized by the plan guard.");
    }
    if (selector === APPROVE_SELECTOR || selector === SET_APPROVAL_FOR_ALL_SELECTOR) {
      if (selector === APPROVE_SELECTOR) {
        const spenderWord = wordAt(body, 0);
        const amountWord = wordAt(body, 1);
        const spender = spenderWord ? addressFromWord(spenderWord) : null;
        if (!spender || !amountWord || /^(0x)?[0-9a-fA-F]*[^0-9a-fA-F]/.test(amountWord)) {
          add(index, "APPROVAL_MALFORMED", "The approval call could not be decoded.");
        } else {
          const amount = BigInt(`0x${amountWord}`);
          if (allowedSpenders.length > 0 && !allowedSpenders.includes(spender)) {
            add(index, "APPROVAL_SPENDER_NOT_ALLOWED", "The approval spender is not allowed.");
          }
          if (amount === MAX_UINT256) add(index, "APPROVAL_UNLIMITED", "Unlimited approvals are not allowed.");
          if (maxAmount !== null && amount > maxAmount) add(index, "APPROVAL_EXCEEDS_CAP", "The approval amount exceeds the cap.");
        }
      } else {
        const operatorWord = wordAt(body, 0);
        const approvedWord = wordAt(body, 1);
        const operator = operatorWord ? addressFromWord(operatorWord) : null;
        if (!operator || !approvedWord) {
          add(index, "APPROVAL_MALFORMED", "The approval call could not be decoded.");
        } else if (allowedSpenders.length > 0 && !allowedSpenders.includes(operator)) {
          add(index, "APPROVAL_SPENDER_NOT_ALLOWED", "The approval operator is not allowed.");
        }
      }
    }
    if (allowedSpenders.length > 0 && selector !== APPROVE_SELECTOR && selector !== SET_APPROVAL_FOR_ALL_SELECTOR) {
      // Calls that name a spender (for example transferFrom) must use an allowed spender.
      if (selector === "0x23b872dd") {
        const fromWord = wordAt(body, 0);
        const toWord = wordAt(body, 1);
        const to = toWord ? addressFromWord(toWord) : null;
        if (fromWord && to && !allowedSpenders.includes(to)) {
          add(index, "CALL_SPENDER_NOT_ALLOWED", "The call spender is not allowed.");
        }
      }
    }
    if (allowedAssets.length > 0 && isAddress(raw.to) && selector !== APPROVE_SELECTOR && selector !== SET_APPROVAL_FOR_ALL_SELECTOR && selector !== DELEGATECALL_SELECTOR) {
      if (!allowedAssets.includes(raw.to.toLowerCase())) add(index, "CALL_ASSET_NOT_ALLOWED", "The call target is not an allowed asset.");
    }
    if (maxAmount !== null && selector !== APPROVE_SELECTOR && selector !== SET_APPROVAL_FOR_ALL_SELECTOR && isAddress(raw.to) && allowedAssets.length > 0) {
      const amountWord = wordAt(body, selector === "0x6e553f65" || selector === "0xb460af94" || selector === "0xba087652" ? 1 : 0);
      if (amountWord && BigInt(`0x${amountWord}`) > maxAmount) {
        add(index, "CALL_AMOUNT_EXCEEDS_CAP", "The call amount exceeds the cap.");
      }
    }
  };

  calls.forEach((call, index) => visit(call, index, Array.isArray(plan) ? (isRecord(call) && call.from !== undefined ? 1 : 0) : 0));

  if (occurrences === 0 && totalRaw > 0) add(-1, "DATA_SUFFIX_MISSING", "The plan has no Builder Code suffix.");
  if (occurrences > 1) add(-1, "DATA_SUFFIX_DUPLICATED", "The plan has more than one Builder Code suffix.");
  if (invalidSuffix) add(-1, "DATA_SUFFIX_INVALID", "A Builder Code suffix is malformed.");
  if (totalRaw > 0) {
    const suffixHex = HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2).toLowerCase();
    for (let i = 0; i < calls.length; i += 1) {
      const call = calls[i];
      if (!isRecord(call) || !isHex(call.data)) continue;
      const lower = call.data.toLowerCase();
      let from = 0;
      let count = 0;
      let first = -1;
      for (;;) {
        const at = lower.indexOf(suffixHex, from);
        if (at < 0) break;
        count += 1;
        if (first < 0) first = at;
        from = at + suffixHex.length;
      }
      if (count > 0 && lower.indexOf(HIRE_BUILDER_CODE_DATA_SUFFIX.slice(2, 10), 0) > first) {
        invalidSuffix = true;
      }
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    builderCodeSuffix: {
      count: occurrences,
      occurrences: occurrenceIndexes,
      valid: occurrences === 1 && !invalidSuffix && totalRaw > 0,
      expected: HIRE_BUILDER_CODE_DATA_SUFFIX,
    },
    calls: totalRaw,
  };
}

/** Send an unsigned calls[] plan (for example from Base Earn or 0x) to the site plan check. */
export async function checkCallPlanRemote(
  plan: UnsignedCallPlan | PlanCall[],
  options: {
    endpoint?: string;
    baseUrl?: string;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    policy?: CallPlanPolicy;
    body?: Record<string, unknown>;
  } = {}
): Promise<{ ok: boolean; status: number; evaluation: CallPlanEvaluation; remote: unknown }> {
  const local = evaluateCallPlan(plan, options.policy);
  const endpoint = options.endpoint ?? "/api/x402/precheck/contract";
  const base = (options.baseUrl ?? "https://valid8tion.xyz").replace(/\/+$/, "");
  if (!/^\/(?!\/)/.test(endpoint)) {
    return { ok: false, status: 0, evaluation: local, remote: { error: "endpoint_malformed" } };
  }
  const calls = Array.isArray(plan) ? plan : isRecord(plan) && Array.isArray(plan.calls) ? plan.calls : [];
  try {
    const response = await fetch(`${base}${endpoint}`, {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/json" },
      body: JSON.stringify({ ...(options.body ?? {}), calls, ...(options.policy ? { policy: options.policy } : {}) }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
      redirect: "error",
    });
    const remote = await response.json().catch(() => null);
    return { ok: response.ok, status: response.status, evaluation: local, remote };
  } catch {
    return { ok: false, status: 0, evaluation: local, remote: { error: "plan_check_unreachable" } };
  }
}
