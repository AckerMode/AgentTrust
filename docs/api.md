# AgentTrust HTTP API & MCP Reference

Base URL (local default): `http://127.0.0.1:8787`
State-changing `/api/v1/*` requests require `X-AgentTrust-Token` obtained from `GET /api/v1/session`.

## HTTP Endpoints
- `GET /healthz`, `GET /readyz`: Liveness & SQLite readiness.
- `GET /api/v1/session`: Per-instance local CSRF token & metadata.
- `POST /api/v1/auth/unlock`: Verify access password (rate-limited, sets `HttpOnly` cookie + Bearer token).
- `POST /api/v1/auth/logout`: Clear session cookie.
- `GET /api/v1/settings`: Active non-secret configuration.
- `POST /api/v1/scans`: Queue passive scan (`target_url`, `mode`, `options`).
- `GET /api/v1/scans`: List/filter scan history (`origin`, `risk_band`, `conformance`, `from`, `to`).
- `GET /api/v1/scans/{scanID}`: Scan status, summary, agents, capabilities, rule outcomes.
- `DELETE /api/v1/scans/{scanID}`: Delete persisted scan.
- `GET /api/v1/scans/{scanID}/findings`: Filterable findings (`severity`, `category`, `q`).
- `GET /api/v1/scans/{scanID}/graph`: Normalized nodes and edges.
- `GET /api/v1/scans/{scanID}/artifacts`: Artifact metadata, CORS headers, and SHA-256 hashes.
- `GET /api/v1/scans/{scanID}/events`: SSE live progress stream with SQLite replay (`Last-Event-ID`).
- `POST /api/v1/scans/{scanID}/cancel`: Cancel active scan.
- `POST /api/v1/scans/{scanID}/browser-probe`: Record browser-originated CORS fetch probe.
- `POST /api/v1/scans/{scanID}/compare/{otherScanID}`: Semantic structural comparison.
- `GET /api/v1/scans/{scanID}/export?format=json|markdown|html`: Export full 20-section report.
- `POST /api/v1/analyze`: Analyze supplied `manifest_json`, `network_json`, `links_json` offline without outbound fetches or persistence.
- `GET /api/v1/rules`, `GET /api/v1/rules/{ruleID}`: Deterministic rule catalogue.
- `GET /api/v1/policies`, `POST /api/v1/policies`: Policy profile CRUD.
- `POST /api/v1/policies/simulate`, `GET /api/v1/policies/simulations`: Deterministic policy simulation.
- `GET /api/v1/assistant/env`, `POST /api/v1/assistant/env/test`, `POST /api/v1/assistant/env/explain`: Optional `.env`-configured LLM helper (disabled when `AGENTTRUST_PUBLIC_DEMO_MODE=true`).
- `POST /api/v1/guardrails/lilight`: Allowlisted forwarding proxy to `https://lilight.ahixlight.com/api/v1/guard` and `/api/v1/steps` for optional visitor BYOK (`ll_live_...`) spend caps, approval gates, and idempotent crash-recovery receipts (in-flight key only, never stored or logged).

## MCP Endpoint (`/mcp`)
Stateless Streamable HTTP (`github.com/modelcontextprotocol/go-sdk`):
- `lookup_security_rule(rule_id)`
- `get_demo_report(demo_id)`
- `explain_finding(rule_id, affected_resource, evidence_redacted)`
- `analyze_agent_artifacts(manifest_json, network_json, optional_links_json)`
