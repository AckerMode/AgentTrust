# AgentTrust

AgentTrust is a local-first, Windows-native security, interoperability, and policy workbench for the **Open Agentic Web** (MVP Profile `0.2` / `0.3`).

It lets developers inspect an agentic website before trusting or linking its published agent network:
- **What it can detect:** Missing/malformed `agent-manifest.json` or network definitions, Neuro SAN Draft 2020-12 schema violations, unresolved internal/peer references, delegation cycles, broad peer policies (`*`), cross-boundary `sly_data` private-context forwarding, exposed credential patterns (redacted + fingerprinted), missing finite execution limits, missing CORS headers, and structural drift across scans.
- **What it cannot detect / prove:** Static scanning does not execute third-party agent code, does not prove trustworthiness or runtime enforcement, and heuristic instruction checks require human review. See [limitations.md](docs/limitations.md).

## Live Deployment (Vercel + Render)
- **Live Workbench & Open Agentic Web Node (Vercel):** https://agenttrust-livid.vercel.app
- **Public Agent Manifest:** https://agenttrust-livid.vercel.app/agent-manifest.json
- **Public Network Definition:** https://agenttrust-livid.vercel.app/agenttrust.network.json
- **Backend API & Public MCP Server (Render):** https://agenttrust-api-vbtk.onrender.com (`/api/v1/*`, `/mcp`, `/healthz`)

## Architecture Overview
- **Backend (`cmd/agenttrust`, `internal/*`):** Pure-Go modular monolith (`Go 1.26+`), `net/http` standard library router, SQLite persistence (`modernc.org/sqlite` with WAL + foreign keys), SSRF-resistant pinned HTTP fetcher, Draft 2020-12 JSON Schema validator (`santhosh-tekuri/jsonschema/v6`), deterministic 42-rule engine, Trust Score engine (`v2.0.0`, `100` → `0` across 6 weighted categories), policy simulator, structural diff engine, JSON/Markdown/HTML exporter, and official Go MCP SDK (`/mcp`).
- **Frontend (`frontend/`):** React 19 + TypeScript + Vite + Tailwind CSS v4 with strict token-driven styling (`tokens.css` / `components.css` from `DESIGN-sap.md`), Overview telemetry (`recharts`), Agent Identity & Capability Inspector, Findings Workbench, React Flow Trust Graph (`@xyflow/react`), Policy Lab, Interactive Official-Runtime Sandbox, Scan Comparison, and optional BYOK OpenAI-compatible/Gemini AI explanation panel.
- **AgentTrust's Own Open Agentic Web Site (`open-agentic/`):** Built from `open-agentic/agenttrust.hocon` via the official `agentify-website` tooling (`build_network.mjs`), exposing `agenttrust_assistant`, `risk_analyst`, and `standard_guide` with read-only tools and CORS-enabled artifacts.

## Windows Setup & PowerShell Commands
Requirements: Go 1.26+, Node.js 22+, npm, Git. No Linux terminal, Docker, WSL2, or Python is required.

```powershell
# Start local development server (backend 127.0.0.1:8787 + frontend 127.0.0.1:5173)
.\scripts\dev.ps1

# Build production frontend + Go binary (bin\agenttrust.exe)
.\scripts\build.ps1

# Stage & build split Vercel frontend bundle (with open-agentic static artifacts)
.\scripts\build-vercel.ps1 -BackendUrl https://agenttrust-api-vbtk.onrender.com

# Run backend, frontend, and optional E2E tests
.\scripts\test.ps1
.\scripts\test.ps1 -IncludeE2E

# Run go vet, gofmt, and TypeScript checks
.\scripts\lint.ps1

# Validate AgentTrust's own Open Agentic Web artifacts & cross-origin partner check
.\scripts\check-agentic-web.ps1

# Package Windows release bundle
.\scripts\package.ps1
```

## Database Location & Retention
- Development default: `./data/agenttrust.db` (configured via `AGENTTRUST_DATA_DIR`).
- Release mode default: `%APPDATA%\AgentTrust\data\agenttrust.db`.
- Raw artifact bodies are **not** stored by default (`AGENTTRUST_STORE_RAW_ARTIFACTS=false`). BYOK LLM keys are **never** stored in SQLite or `.env`.

## Optional Model Configuration
AgentTrust works 100% without any LLM. To optionally explain deterministic findings, configure an OpenAI-compatible endpoint in the **AI Assistant** tab (e.g., Ollama `http://127.0.0.1:11434/v1`, LM Studio `http://127.0.0.1:1234/v1`, or a cloud endpoint).

## Optional Docker Support
```powershell
docker compose up --build
```
Bound to `127.0.0.1:8787` only, non-root user, read-only root filesystem, SQLite persisted in `./data`.

## Documentation
- [Architecture](docs/architecture.md)
- [Security Model](docs/security-model.md)
- [Rule Catalogue](docs/rule-catalogue.md)
- [HTTP API & MCP](docs/api.md)
- [Specification Compliance (H01–H13)](docs/specification-compliance.md)
- [Deployment Guide (Render + Vercel + UptimeRobot)](docs/deployment.md)
- [Local Setup](docs/local-setup.md)
- [Known Limitations](docs/limitations.md)
- [Upstream Pinned Versions](docs/upstream-versions.md)
