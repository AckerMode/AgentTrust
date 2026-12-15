# Upstream Versions & Compatibility Baseline

Pinned upstream repositories used by AgentTrust (`2026-12-15`):

| Component | Upstream Repository | Pinned Commit | Notes |
| --- | --- | --- | --- |
| Open Agentic Web MVP Spec & `agentify-website` | `https://github.com/cognizant-ai-labs/agentic-web` | `8ed7a3da0faf3b83b3d2990047a47916a0030f33` | MVP Profile `0.3` (18 Nov 2026); `build_network.mjs`, `serve_site.mjs`, `check_partner.mjs`, browser runtime (`nsdeploy` `53a787c` + upstream key-redaction fix in `llm.js`/`provider-http-error.js`) |
| Neuro SAN Agent Network Schema | `https://github.com/cognizant-ai-lab/neuro-san` | `0c3ca0569df2303d54474d48ada10634661cf7ea` | `docs/agent_network_schema.hocon` converted to Draft 2020-12 JSON Schema at `internal/network/schemas/agent_network.schema.json` |

## Compatibility Targets
- Open Agentic Web MVP Profile `0.2` and `0.3` (default `0.3`, configurable via `AGENTTRUST_PROFILE_VERSION`).
- MCP Specification `2026-07-28` via `github.com/modelcontextprotocol/go-sdk`.
- JSON Schema Draft 2020-12 via `github.com/santhosh-tekuri/jsonschema/v6`.
