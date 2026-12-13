// Registers AgentTrust's read-only public Open Agentic Web capabilities.
// Exposes tools backed by AgentTrust's deterministic Go backend API when hosted,
// with safe deterministic read-only fallbacks for static/bridge inspection.

const SITE_BASE = new URL("./", import.meta.url);
let cachedMcpUrl = "";

async function resolveMcpEndpoint() {
  if (cachedMcpUrl) return cachedMcpUrl;
  try {
    const resp = await fetch(new URL("agent-mcp.json", SITE_BASE).href, { cache: "no-store" });
    if (resp.ok) {
      const doc = await resp.json();
      if (doc && typeof doc.endpoint === "string" && /^https?:\/\//i.test(doc.endpoint)) {
        cachedMcpUrl = doc.endpoint;
        return cachedMcpUrl;
      }
    }
  } catch {}
  cachedMcpUrl = `${SITE_BASE.origin}/mcp`;
  return cachedMcpUrl;
}

async function callBackendMCP(toolName, args) {
  const endpoint = await resolveMcpEndpoint();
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
    return { ok: false, reason: `AgentTrust MCP endpoint returned HTTP ${res.status}` };
  }
  const data = await res.json();
  if (data.error) {
    return { ok: false, reason: data.error.message || "MCP tool call failed" };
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

class SiteActions {
  static registerActions(actions) {
    actions.register({
      name: "lookup_security_rule",
      description: "Look up an AgentTrust deterministic security or interoperability rule definition (e.g. AT-PUB-001, AT-PEER-002, AT-DATA-004) with severity, logic, OWASP mapping, and remediation.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["rule_id"],
        properties: {
          rule_id: { type: "string", minLength: 3, maxLength: 32, description: "Rule ID such as AT-PUB-001." }
        }
      },
      execute: (args) => callBackendMCP("lookup_security_rule", { rule_id: args.rule_id })
    });

    actions.register({
      name: "get_demo_report",
      description: "Retrieve a sanitized deterministic scan summary for AgentTrust's built-in 'vulnerable' or 'hardened' demonstration fixture.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["demo_id"],
        properties: {
          demo_id: { type: "string", enum: ["vulnerable", "hardened"], description: "Demo fixture identifier." }
        }
      },
      execute: (args) => callBackendMCP("get_demo_report", { demo_id: args.demo_id })
    });

    actions.register({
      name: "explain_finding",
      description: "Obtain deterministic impact, preconditions, and remediation guidance for an AgentTrust finding by rule_id without altering its deterministic severity.",
      effect: "read",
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
      execute: (args) => callBackendMCP("explain_finding", args)
    });

    actions.register({
      name: "analyze_supplied_agent_artifacts",
      description: "Deterministically analyze caller-supplied manifest_json and network_json (max 256KB each) without contacting external hosts or persisting data.",
      effect: "read",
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
      execute: (args) => callBackendMCP("analyze_agent_artifacts", args)
    });
  }
}

export const registerActions = SiteActions.registerActions;
