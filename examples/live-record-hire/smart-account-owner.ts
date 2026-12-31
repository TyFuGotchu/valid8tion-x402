/**
 * Smart-account owner rule.
 *
 * The smart account owner controls the account. An agent gets a Smart Sessions
 * permission for allowlisted swap calls and a HireSwitch active check. The owner
 * grants the permission, updates caps or expiry, and revokes at any time.
 * The agent does not get owner rights, withdrawal rights or approvals.
 */
import { buildHirePermissions } from "valid8tion-x402/hire";

export function ownerPermissionPlan(input: {
  account: `0x${string}`;
  agents: Array<{ agentKey: `0x${string}`; listingId?: string; maxTradeUsdCents?: number }>;
  allowedTokens: `0x${string}`[];
  maxTradeUsdCents: number;
  maxDailyUsdCents: number;
  validUntil: number;
  hireSwitch?: `0x${string}` | null;
}) {
  const built = buildHirePermissions({
    account: input.account,
    allowedTokens: input.allowedTokens,
    maxTradeUsdCents: input.maxTradeUsdCents,
    maxDailyUsdCents: input.maxDailyUsdCents,
    validUntil: input.validUntil,
    hireSwitch: input.hireSwitch ?? null,
    agents: input.agents,
  });

  return {
    owner: input.account,
    ownerActions: [
      "Install each permission on the smart account.",
      "Change caps, token list, expiry, or roster from the owner account.",
      "Revoke any permission or deactivate the agent through HireSwitch.",
    ],
    permissions: built.permissions,
    summary: built.summary,
    disclaimer: built.disclaimer,
  };
}
