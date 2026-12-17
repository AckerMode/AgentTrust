# AgentTrust: 2-Minute Demo Narration Script (Target: 95-110 Seconds)

- **0:00–0:12 | The Problem (Overview Dashboard)**
  > "As websites publish autonomous AI agents on the Open Agentic Web, connecting to an unknown agent network carries real risk: exposed credentials, broad peer delegation, missing schemas, or private-context leaks. I built **AgentTrust** as a security, trust, and policy layer directly on the official Open Agentic Web standard."

- **0:12–0:25 | Live Overview & Deterministic Engine (Dashboard)**
  > "AgentTrust runs a deterministic 42-rule security engine with no LLM required, and tracks real scan telemetry, Trust Score distributions, and conformance across inspected websites."

- **0:25–0:45 | Scanning a Real Agent Network (Scan Launcher → Findings & Trust Score)**
  > "Let's scan a target agent network URL. After confirming explicit passive-scan consent, AgentTrust fetches `agent-manifest.json`, resolves the Neuro SAN network JSON, verifies browser CORS, and produces an explainable **Trust Score** out of 100 across six weighted categories, flagging confirmed evidence like wildcard `allowed_peers`, missing input schemas, and redacted secrets."

- **0:45–1:05 | Inspecting Agents, Trust Graph & Policy Lab (Agents → Trust Graph → Policy Lab)**
  > "In the **Agents** tab, developers inspect every agent's classified capabilities and constraints without reading raw JSON. The **Trust Graph** maps agents, tools, MCP endpoints, and external peers interactively. And in **Policy Lab**, deterministic rules enforce `DENY` or `REQUIRE_APPROVAL` on high-risk actions and cross-boundary `sly_data`."

- **1:05–1:30 | Consent-Gated Cross-Site Interoperability (Sandbox & External Caller Demo)**
  > "In the **Sandbox**, AgentTrust uses the official `agentify-website` browser runtime. Before contacting an external agent network, it runs pre-flight validation, displays origin and capabilities, blocks disallowed calls, and requires explicit user consent while keeping BYOK keys and `sly_data` strictly isolated. And because AgentTrust itself exposes a compliant `agent-manifest.json` and `/mcp` endpoint, external sites can discover and call AgentTrust's security tools cross-origin."

- **1:30–1:45 | Reports & Closing (Export HTML / Closing)**
  > "Finally, teams can export self-contained JSON, Markdown, or HTML security audit reports and compare drift across scans, making the Open Agentic Web transparent, inspectable, and controllable."
