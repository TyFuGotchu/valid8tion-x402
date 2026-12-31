/**
 * Wallet view: show a plain-language permission summary to the user account owner.
 */
import { HIRE_DISCLAIMER, buildHirePermission, summarizeHirePermission } from "valid8tion-x402/hire";

export function permissionSummaryForWallet(input: {
  account: `0x${string}`;
  agentKey: `0x${string}`;
  allowedTokens: `0x${string}`[];
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  validUntil: number;
  maxSlippageBps?: number;
  hireSwitch?: `0x${string}` | null;
}) {
  const permission = buildHirePermission(input);
  const summary = summarizeHirePermission(permission);
  return {
    agent: summary.agent,
    can: summary.can,
    cannot: summary.cannot,
    disclaimer: HIRE_DISCLAIMER,
    permission,
  };
}
