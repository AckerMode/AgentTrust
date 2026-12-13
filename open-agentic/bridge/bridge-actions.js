// Read-only public capabilities AgentTrust shares with calling Open Agentic Web sites
// via the action bridge. Only read operations are exposed; no visitor secrets or private context.

const SELF_ORIGIN = new URL("../", import.meta.url).origin;
let cachedBridgeMcpUrl = "";

async function resolveBridgeMcpEndpoint() {
  if (cachedBridgeMcpUrl) return cachedBridgeMcpUrl;
  try {
    const resp = await fetch(new URL("../agent-mcp.json", import.meta.url).href, { cache: "no-store" });
    if (resp.ok) {
      const doc = await resp.json();
      if (doc && typeof doc.endpoint === "string" && /^https?:\/\//i.test(doc.endpoint)) {
        cachedBridgeMcpUrl = doc.endpoint;
        return cachedBridgeMcpUrl;
      }
    }
  } catch {}
  cachedBridgeMcpUrl = `${SELF_ORIGIN}/mcp`;
  return cachedBridgeMcpUrl;
}

async function bridgeCallMCP(toolName, args) {
  const endpoint = await resolveBridgeMcpEndpoint();
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json, text/event-stream" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: Date.now(),
      method: "tools/call",
      params: { name: toolName, arguments: args }
    })
  });
  if (!res.ok) {
    return { ok: false, reason: `AgentTrust MCP returned HTTP ${res.status}` };
  }
  const data = await res.json();
  if (data.error) {
    return { ok: false, reason: data.error.message || "MCP call failed" };
  }
  if (data.result?.structuredContent) {
    return data.result.structuredContent;
  }
  const text = data.result?.content?.[0]?.text;
  if (text) {
    try { return JSON.parse(text); } catch { return { text }; }
  }
  return data.result || {};
}

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "lookup_security_rule",
      description: "Look up an AgentTrust deterministic security or interoperability rule definition.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["rule_id"],
        properties: { rule_id: { type: "string", minLength: 3, maxLength: 32 } }
      },
      execute: (args) => bridgeCallMCP("lookup_security_rule", { rule_id: args.rule_id })
    });

    actions.register({
      name: "get_demo_report",
      description: "Retrieve a sanitized deterministic scan summary for AgentTrust's 'vulnerable' or 'hardened' demo fixture.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["demo_id"],
        properties: { demo_id: { type: "string", enum: ["vulnerable", "hardened"] } }
      },
      execute: (args) => bridgeCallMCP("get_demo_report", { demo_id: args.demo_id })
    });

    actions.register({
      name: "explain_finding",
      description: "Explain a deterministic AgentTrust finding by rule_id.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["rule_id"],
        properties: {
          rule_id: { type: "string", minLength: 3, maxLength: 32 },
          affected_resource: { type: "string", maxLength: 160 },
          evidence_redacted: { type: "string", maxLength: 400 }
        }
      },
      execute: (args) => bridgeCallMCP("explain_finding", args)
    });

    actions.register({
      name: "analyze_supplied_agent_artifacts",
      description: "Analyze caller-supplied manifest_json and network_json deterministically without outbound fetches or persistence.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["manifest_json", "network_json"],
        properties: {
          manifest_json: { type: "string", minLength: 2, maxLength: 262144 },
          network_json: { type: "string", minLength: 2, maxLength: 262144 },
          optional_links_json: { type: "string", maxLength: 262144 }
        }
      },
      execute: (args) => bridgeCallMCP("analyze_agent_artifacts", args)
    });
  }
}

export const registerActions = BridgeActions.registerActions;
