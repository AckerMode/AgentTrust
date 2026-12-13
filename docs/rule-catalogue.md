# AgentTrust Deterministic Rule Catalogue

All 42 baseline deterministic rules live in `internal/rules/` and can be inspected via `GET /api/v1/rules` or MCP `lookup_security_rule`.

| Category | Rule IDs | Summary |
| --- | --- | --- |
| Publication & Interop | `AT-PUB-001` .. `AT-PUB-012` | Manifest availability/JSON, required network fields, duplicate names, front agent resolution, network JSON & Neuro SAN Draft 2020-12 schema validation, unresolved internal refs, invalid refs, CORS headers, non-HTTPS production artifacts. |
| Peer & Delegation | `AT-PEER-001` .. `AT-PEER-007` | Broad peer policy, wildcard `*` allowance, unpermitted peer origins, unresolved peer/link slots, delegation cycles, excessive delegation depth, excessive external origin count. |
| Capabilities & Tools | `AT-CAP-001` .. `AT-CAP-006` | Broad MCP tool exposure, unrestricted input schemas, weakly constrained writes, irreversible action confirmation concerns, external tool origins, excessive single-agent capability access. |
| Private Context & Secrets | `AT-DATA-001` .. `AT-DATA-005` | Sensitive-looking `sly_data` fields, broad/boolean `sly_data` forwarding, `sly_data` crossing to external peers, redacted credential-like values in public artifacts or instructions. |
| Instruction Heuristics | `AT-INST-001` .. `AT-INST-004` | Heuristic indicators for instruction override attempts, secret disclosure requests, external exfiltration language, and untrusted peer instruction boundaries (never claimed as proof of malice). |
| Execution & Code | `AT-EXEC-001` .. `AT-EXEC-005` | Missing finite execution limits (`max_steps`/`max_execution_seconds`), excessive limits, undeclared executable bundles, missing SRI integrity metadata, unverifiable runtime isolation. |
| Provenance | `AT-PROV-001` .. `AT-PROV-003` | Informational content digest / publisher provenance observations, and artifact SHA-256 drift across scans. |
