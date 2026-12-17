# AgentTrust: Demo Narration Script (1:48 Total)

Devpost Rule (H11): Record your own spoken explanation over the silent master video (`docs/demo-recording.mp4` or `docs/demo-recording.webm`). Use `docs/demo-recording-tts-preview.mp4` strictly as a timing rehearsal reference.

- **0:00 - 0:26 | Problem & Passive Scan Launch**
  - Visual: Dashboard & Scans opens cleanly with deterministic metrics and quick actions, then scrolls to launch a consent-gated passive scan of https://pricing-beacon-hub.github.io/pricing_beacon.
  > "Connecting to unfamiliar Open Agentic Web agents risks leaked keys, unsafe peer delegation, or missing schemas. I built AgentTrust as a deterministic security workbench directly on the official Open Agentic Web standard. Let us run a consent-gated scan on a live site."

- **0:26 - 0:39 | Trust Score & Deterministic Findings**
  - Visual: Findings tab loads the 6-category Trust Score (93/100), 42-rule deterministic breakdown, OWASP Agentic tags, live CORS probe status, and JSON/Markdown/HTML export buttons.
  > "With zero LLM required, forty-two deterministic rules score the site across six weighted categories, flagging evidence pointers, OWASP mappings, and live CORS headers, with full HTML and Markdown audit exports."

- **0:39 - 0:52 | Agent Identity & Capability Inspector**
  - Visual: Agents inspector displays pricing_librarian, its JSON parameter schema, SHA-256 instruction fingerprint, redacted prompt instructions, and deterministic MCP Server / External badges.
  > "In the Agents inspector, developers inspect every agent's JSON schema, SHA-256 instruction hash, redacted prompt text, and classified capabilities like MCP Server before delegating."

- **0:52 - 1:03 | Interactive Agent Topology Map**
  - Visual: Trust Graph renders the dark command-center React Flow Agent Topology Map with risk halos, DISCOVERED AGENTS & BOUNDARIES sidebar, STATUS/TOPOLOGY FLOW telemetry, and node isolation.
  > "Trust Graph visualizes agents, tools, MCP endpoints, and external boundaries in React Flow, pairing color-coded risk halos with real scan metrics."

- **1:03 - 1:16 | Policy Lab & Overview Telemetry**
  - Visual: Policy Lab evaluates deterministic ALLOW / REQUIRE_APPROVAL / DENY policy decisions on cross-boundary sly_data, then returns to Dashboard telemetry charts (Trust Score Distribution and 6-Category Breakdown).
  > "Policy Lab enforces deterministic allow, require approval, or deny rules on external calls and private sly_data. Back on the Dashboard, charts summarize Trust Scores across scanned sites."

- **1:16 - 1:38 | Consent-Gated Sandbox & Live LiLight Guardrails**
  - Visual: Sandbox runs Pre-Flight Policy Gate on pricing_beacon, pauses on live LiLight /api/v1/guard spend cap (showing real approval_id), then executes live via Groq BYOK + pricing-beacon-mcp and records an idempotent LiLight /api/v1/steps receipt.
  > "In Sandbox, AgentTrust runs the official browser runtime behind pre-flight checks, explicit consent, and optional LiLight guardrails. An over-cap run pauses cleanly with a LiLight approval ID. Next, with crash recovery enabled, the agent executes live using browser-only BYOK keys and commits an idempotent step receipt."

- **1:38 - 1:48 | Published Open Agentic Node & Closing**
  - Visual: Closing overview and Published Manifest (/agent-manifest.json) footer link showing AgentTrust's own Open Agentic Web node and read-only /mcp tools.
  > "AgentTrust also exposes its own agent-manifest.json and read-only MCP endpoint cross-origin, making the Open Agentic Web inspectable and controllable."
