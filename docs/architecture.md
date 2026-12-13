# AgentTrust Architecture

## Components
1. **Modular Monolith Backend (`cmd/agenttrust`, `internal/*`)**:
   - `internal/config`: Environment & `.env` validation with release-mode SSRF safeguards.
   - `internal/fetch`: SSRF-resistant HTTP client with DNS IP validation, pinned dialing, hop-by-hop redirect checks, proxy disabling, and strict byte limits.
   - `internal/manifest`: Open Agentic Web `agent-manifest.json` and `links.json` parser with exact network matching.
   - `internal/network`: Neuro SAN Draft 2020-12 JSON Schema validator (`agent_network.schema.json`), `commondefs` expansion, and normalized model builder.
   - `internal/graph`: Node/edge extractor, DFS cycle detector, and depth analyzer.
   - `internal/rules`: 42 individually testable deterministic rules across 7 categories.
   - `internal/risk`: Deterministic risk index (`v1.0.0`), coverage percentage, and conformance aggregator.
   - `internal/policy`: Deterministic policy evaluator (`DENY > REQUIRE_APPROVAL > ALLOW_WITH_RESTRICTIONS > ALLOW`).
   - `internal/diff`: Semantic structural scan comparison ignoring JSON key ordering.
   - `internal/report`: 20-section JSON & Markdown exporter.
   - `internal/mcp`: Official Go MCP SDK (`v1.9.1`) read-only Streamable HTTP server at `/mcp`.
   - `internal/store` & `migrations`: SQLite persistence with WAL mode, foreign keys, and busy timeout.
   - `internal/events`: Live scan event pub/sub feeding `/api/v1/scans/{id}/events` SSE with SQLite replay.
2. **React Workbench (`frontend/`)**:
   - Single-page workbench communicating via `/api/v1/*` with per-instance `X-AgentTrust-Token` CSRF protection and browser-side CORS probing.
3. **AgentTrust Open Agentic Web Site (`open-agentic/`)**:
   - Official `agentify-website` browser runtime (`open-agentic/runtime/`) executing `agenttrust.network.json` (`agenttrust_assistant`, `risk_analyst`, `standard_guide`) with cross-origin `bridge/action-bridge.html`.

## Scan Pipeline & State Machine
`QUEUED` -> `VALIDATING_TARGET` -> `FETCHING_MANIFEST` -> `PARSING_MANIFEST` -> `FETCHING_LINKS` -> `FETCHING_NETWORK` -> `VALIDATING_NETWORK` -> `BUILDING_GRAPH` -> `RUNNING_RULES` -> `CHECKING_CONFORMANCE` -> `FINALIZING` -> (`COMPLETED` | `COMPLETED_WITH_WARNINGS` | `FAILED` | `CANCELLED`).

## Consent Boundaries
- Outbound passive scans require explicit user confirmation in the UI showing the normalized origin and planned GET URLs.
- Peer networks are recorded as unexpanded references by default and are never auto-traversed without explicit user action.
- Browser-side LLM inference keeps visitor BYOK keys strictly in browser session memory and forwards them only to the user-selected router.
