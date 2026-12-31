# Live Record + Hire examples

Small TypeScript examples for the 0.11.0 Live Record and Hire helpers. They show call shapes. They are not a trading system and do not run trades.

- `agent-loop.ts`: request a trade permit, verify it offline, enforce it with `withTradePermit`, and submit the execution hash.
- `hired-agent.ts`: a hired agent serves a user account with `withHiredTradePermit`, limits, an active check, minimum output, Builder Code `bc_32m3uifx`, and execution reporting.
- `wallet-permission-summary.ts`: turn a Hire permission into the plain-language summary a wallet shows a user.
- `smart-account-owner.ts`: the smart-account owner rule and the calls the owner makes to grant or revoke an agent permission.
- `mcp-client.ts`: call Live Record and Hire tools on the Valid8 MCP endpoint with plain JSON-RPC over HTTP.

Every Hire flow carries this notice: Not financial advice. Agents can lose money. Past results do not predict future results.

Run the local checks from the repository root:

```
npx vitest run src/live-record.test.ts src/hire.test.ts
```

The examples use placeholder values. Review every value before you use a live account.
