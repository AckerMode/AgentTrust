# AgentTrust: Devpost Submission Draft

## Project Name
AgentTrust

## Tagline
Security, trust, and risk intelligence for the Open Agentic Web.

## Short Description
AgentTrust inspects Open Agentic Web manifests and Neuro SAN agent networks before you connect to them, detecting capability risks, private-context (`sly_data`) leaks, prompt-injection indicators, and policy violations with deterministic evidence, explainable Trust Scores, an interactive React Flow Trust Graph, and a consent-gated browser execution Sandbox.

## Problem Statement
As websites expose autonomous AI agents through public manifests (`agent-manifest.json`) and portable agent networks (`*.network.json`), users and developers face an immediate trust gap:
- What capabilities and tools does an unfamiliar agent actually declare?
- Does it forward sensitive private context (`sly_data`) or credentials across origins?
- Does it use wildcard peer policies (`allowed_peers: ["*"]`), missing input schemas, or unbounded execution limits?
- Can an external site override your inference router or exfiltrate your BYOK API key?

## Solution
Built directly on the official **Open Agentic Web MVP specification** (`cognizant-ai-labs/agentic-web` + Neuro SAN Draft 2020-12 schema) rather than inventing a proprietary format or runtime, AgentTrust delivers:
1. **Deterministic Security Scanner & 42-Rule Engine:** Inspects `agent-manifest.json`, resolved network JSON, `links.json`, and CORS headers through an SSRF-hardened pinned HTTP fetcher across 7 rule groups (`AT-PUB`, `AT-PEER`, `AT-CAP`, `AT-DATA`, `AT-INST`, `AT-EXEC`, `AT-PROV`) without needing any LLM.
2. **Explainable Trust Score (`0–100`):** Starts at `100` and deducts deduplicated, confidence-weighted penalties (`Critical -25`, `High -15`, `Medium -7`, `Low -3`) across 6 weighted categories (`Identity & provenance`, `Network transparency`, `Capability safety`, `Instruction safety`, `Data privacy`, `Interaction & peer safety`), with an explicit `Insufficient evidence` state for failed/empty scans.
3. **Agent Identity & Capability Inspector:** Breaks down every agent's role, redacted instructions, input schemas, execution limits, and deterministic capability classifications (`Read-only`, `Write`, `Financial / Transactional`, `MCP Server`, `External Network / API`, etc.).
4. **Interactive Agent Topology Map (React Flow):** Visualizes discovered agents, declared tools, MCP endpoints, external peers, and unresolved references with severity-coded status rings, a `DISCOVERED AGENTS & BOUNDARIES` list, real telemetry metrics, and 1-click **Load Demo Topology (Offline)** mode.
5. **Deterministic Policy Lab & Controlled Browser Sandbox (with Optional LiLight Guardrails):** Evaluates `ALLOW` / `ALLOW_WITH_RESTRICTIONS` / `REQUIRE_APPROVAL` / `DENY` policies, executes live cross-site interactions inside the official `agentify-website` browser runtime with explicit pre-flight consent, isolated `sly_data`, and browser-only BYOK key isolation, and optionally integrates [LiLight](https://lilight.ahixlight.com) spend caps, human-approval gates (`/api/v1/guard`), and idempotent crash-recovery step receipts (`/api/v1/steps`).
6. **AgentTrust's Own Compliant Agentic Website:** Publishes `agent-manifest.json`, `agenttrust.network.json`, `links.json`, and read-only `/mcp` tools (`lookup_security_rule`, `get_demo_report`, `explain_finding`, `analyze_agent_artifacts`) so external agentic sites can discover and call AgentTrust cross-origin.

## Technology Stack
- **Backend:** Go 1.26 modular monolith, SQLite WAL (`modernc.org/sqlite`), Draft 2020-12 JSON Schema (`jsonschema/v6`), Official Go MCP SDK (`modelcontextprotocol/go-sdk`), SSRF-pinned `net/http` client.
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, `@xyflow/react` (React Flow), `recharts`, `lucide-react`, token-driven CSS system (`DESIGN-sap.md`).
- **Open Agentic Web Compliance:** Official `cognizant-ai-labs/agentic-web` `build_network.mjs`, `check_partner.mjs`, `agentify-website` browser runtime, and `action-bridge.html`.
- **Deployment:** Split HTTPS production deployment across Vercel (`https://agenttrust-livid.vercel.app` hosting the React 19 workbench + CORS-enabled Open Agentic Web node) and Render Go API-only container (`https://agenttrust-api-vbtk.onrender.com` serving `/api/v1/*`, `/mcp`, `/healthz` + UptimeRobot keep-alive).

## Live Links & Artifacts
- **Live AgentTrust Workbench & Open Agentic Web Site (Vercel):** `https://agenttrust-livid.vercel.app`
- **Public Agent Manifest:** `https://agenttrust-livid.vercel.app/agent-manifest.json`
- **Public Network Definition:** `https://agenttrust-livid.vercel.app/agenttrust.network.json`
- **Backend API & Public MCP Server (Render):** `https://agenttrust-api-vbtk.onrender.com` (`/mcp`, `/healthz`)
- **Open Source Repository:** `https://github.com/AckerMode/AgentTrust`

## Quick Judge Evaluation Guide
1. Open `https://agenttrust-livid.vercel.app`. On first load, click **Run Live Self Scan** or **Load Demo Topology (Offline)** directly on `Dashboard & Scans`, `Findings`, or `Trust Graph`, or scan `https://pricing-beacon-hub.github.io/pricing_beacon`.
2. Inspect the 6-category **Trust Score** (`Findings`), declared capabilities & redacted instructions (`Agents`), interactive **Agent Topology Map** (`Trust Graph`), and deterministic `ALLOW`/`REQUIRE_APPROVAL`/`DENY` simulator (`Policy Lab`).
3. To test live LLM inference in **AI Assistant** or **Sandbox** (`https://pricing-beacon-hub.github.io/pricing_beacon`), supply any browser BYOK key (OpenRouter, Gemini, Groq, Otari) or local Ollama (`http://127.0.0.1:11434/v1`); when backend `AGENTTRUST_LILIGHT_API_KEY` is configured on Render, **Runtime Execution Guardrails** in Sandbox activates hosted LiLight crash-recovery checkpointing automatically (or accepts your own `ll_live_...` override), while keeping all keys invisible to the browser.

## What's Next
- Community reputation feeds and signed provenance attestation verification.
- Expanded active MCP capability probing with explicit consent boundaries.
