/**
 * Hired agent: serve a user account under Hire limits.
 * The user account stays the owner. The agent requests permits, enforces them,
 * checks Hire limits, appends the Builder Code and reports the execution.
 */
import {
  HireAgentClient,
  getHireAssignments,
  withHiredTradePermit,
} from "valid8tion-x402/hire";
import { LiveRecordClient, type LiveVerificationKey } from "valid8tion-x402/live-record";

export async function serveHireAssignment(options: {
  agentKey: `0x${string}`;
  signMessage: (message: string) => Promise<`0x${string}`>;
  account: `0x${string}`;
  keys: readonly LiveVerificationKey[];
  client: LiveRecordClient;
  stateReader?: () => Promise<unknown>;
  isActive: (account: `0x${string}`, agent: `0x${string}`) => Promise<boolean>;
  sign: (context: unknown) => Promise<{ txHash: `0x${string}` }>;
}) {
  const agent = new HireAgentClient(options.agentKey, options.signMessage, { integrator: "my-agent" });
  const assignments = await getHireAssignments(options.agentKey, options.signMessage, {
    fetchImpl: fetch,
    integrator: "my-agent",
  });
  console.log("assignments", assignments.assignments.length);

  const assignment = assignments.assignments.find(
    (item) => item.account.toLowerCase() === options.account.toLowerCase() && item.status === "active"
  );
  if (!assignment) throw new Error("No active Hire assignment for this account.");

  const limits = await agent.getHireLimits({ account: options.account, hireId: assignment.hireId });
  console.log("limits", limits);

  const request = {
    recordId: assignment.recordId ?? null,
    sellToken: assignment.limits.allowedTokens[0],
    buyToken: assignment.limits.allowedTokens[1],
    sellAmountRaw: "10000000",
    minBuyAmountRaw: "3000000000000000",
    spender: "0x2626664c2603336e57b271c5c0b26f421741e481",
    recipient: options.account,
    policy: {
      allowedTokens: assignment.limits.allowedTokens,
      maxTradeUsdCents: assignment.limits.maxTradeUsdCents,
      maxDailyUsdCents: assignment.limits.maxDailyUsdCents,
    },
    wallet: options.account,
  };

  return withHiredTradePermit(options.sign as never, {
    client: options.client,
    agent,
    account: options.account,
    request,
    mode: "enforce",
    keys: options.keys,
    referenceOut: 3_000_000_000_000_000n,
    reader: { isActive: options.isActive },
    stateReader: options.stateReader,
    onReport: (report) => console.log("hire report", report.stage, report.decision, report.error),
  });
}
