/**
 * MCP client example for the Valid8 MCP endpoint (tools 1.5.0, 39 tools).
 * Uses plain JSON-RPC over HTTP, so no MCP SDK dependency is needed.
 */
const MCP_URL = "https://valid8tion.xyz/api/mcp";

async function rpc(method: string, params: Record<string, unknown>, id: number) {
  const response = await fetch(MCP_URL, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await response.text();
  if (!response.ok) throw new Error(`MCP HTTP ${response.status}: ${text.slice(0, 200)}`);
  const line = text.split("\n").find((item) => item.startsWith("data: "))?.slice(6) ?? text;
  return JSON.parse(line);
}

export async function mcpClientExample(
  recordId: string,
  agentA = "agent-a.example",
  agentB = "agent-b.example"
) {
  await rpc("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "example", version: "0.11.3" } }, 1);
  const tools = await rpc("tools/list", {}, 2);
  console.log("tool count", tools.result?.tools?.length ?? 0);

  const listing = await rpc("tools/call", { name: "list_hireable_agents", arguments: { limit: 5 } }, 3);
  const tiers = await rpc("tools/call", { name: "get_vld8_tiers", arguments: {} }, 4);
  const record = await rpc("tools/call", { name: "get_live_record", arguments: { recordId } }, 5);
  const check = await rpc("tools/call", { name: "verify_live_record", arguments: { recordId } }, 6);
  // valid8_trust_check takes two agents (id, domain or Base address) and returns a signed summary (valid8.trust-check.v1).
  const trustCheck = await rpc(
    "tools/call",
    { name: "valid8_trust_check", arguments: { agentA, agentB } },
    7
  );

  return { listing, tiers, record, check, trustCheck };
}
