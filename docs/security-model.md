# AgentTrust Security Model

## Threat Model
AgentTrust parses untrusted remote Open Agentic Web manifests, network definitions, and agent instructions on a developer's Windows workstation. Primary threats addressed:
1. Server-Side Request Forgery (SSRF) via user-supplied URLs, DNS rebinding, IPv4-mapped IPv6 bypasses, or open redirects.
2. Localhost API abuse (cross-origin state-changing requests or DNS rebinding against `127.0.0.1:8787`).
3. Prompt injection via untrusted remote instructions.
4. Credential leakage in logs, SQLite, reports, or cross-origin peer calls.
5. Malicious or over-privileged MCP endpoints and `sly_data` private-context leakage.

## Protections Implemented
- **SSRF Protection (`internal/fetch`)**: Enforces `https://` by default; rejects embedded userinfo, non-HTTP schemes, malformed IDNs, loopback, RFC 1918 private IPv4, IPv6 ULA, link-local/cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), multicast, CGNAT, and `::ffff:` IPv4-mapped IPv6 addresses. Resolves DNS once, rejects mixed public/private answer sets, pins the dialed socket directly to the validated IP, disables HTTP proxies, and revalidates every redirect hop (max 5, blocking HTTPS->HTTP downgrades).
- **Local API Protection (`internal/httpapi`, `internal/security`)**: Binds `127.0.0.1:8787` by default, validates `Host` headers, enforces same-origin checks on mutations, rate-limits failed `/api/v1/auth/unlock` attempts per client IP (with opt-in `AGENTTRUST_TRUST_PROXY=true` rightmost `X-Forwarded-For` extraction behind reverse proxies), confines SPA static paths within `distDir`, restricts `?auth_token=` query params to SSE/export GET routes, and requires per-instance random `X-AgentTrust-Token` on `POST`/`DELETE` routes.
- **BYOK Boundaries**: Visitor LLM API keys remain in browser memory/`sessionStorage` and are never sent to target peer sites or stored by the Go backend. Optional visitor LiLight guardrail keys (`ll_live_...`) are kept in browser `sessionStorage` and forwarded only in-flight to the hardcoded allowlisted `https://lilight.ahixlight.com/api/v1/guard` and `/api/v1/steps` endpoints with secret redaction across logs and error responses.
- **Private Context (`sly_data`)**: Policy defaults deny cross-boundary `sly_data` forwarding (`POL-RESTRICT-SLY-DATA`) and rules `AT-DATA-001..003` surface sensitive or broad forwarding declarations.
- **Untrusted Instructions & Code**: Agent instructions are never executed as code or elevated into AgentTrust system prompts; remote coded-tool bundles are never executed in P0.
- **MCP Exposure**: `/mcp` exposes only bounded read-only tools (`lookup_security_rule`, `get_demo_report`, `explain_finding`, `analyze_agent_artifacts`) with input size caps, rate limiting, path rejection, and zero outbound fetches.
- **Data Retention**: Sensitive HTTP headers (`Authorization`, `Cookie`) are stripped; secret-like strings are redacted before storage/display with only a masked snippet and SHA-256 prefix fingerprint retained; raw artifact retention is opt-in (`false` by default).
