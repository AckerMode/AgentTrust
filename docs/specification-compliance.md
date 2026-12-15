# Open Agentic Web & Hackathon Specification Compliance

## Hackathon Requirements Mapping (H01–H13)

| ID | Requirement | AgentTrust Implementation | Verification |
| --- | --- | --- | --- |
| H01 | Public agentic website | React workbench + `open-agentic/` static artifacts served over HTTPS | Deploy to Vercel + Render |
| H02 | Conforming public JSON manifest | `open-agentic/agent-manifest.json` served at `/agent-manifest.json` | `build_network.mjs --check` & `check_partner.mjs` |
| H03 | Public network definition | Resolved `agenttrust.network.json` built from `agenttrust.hocon` | `build_network.mjs --check` |
| H04 | Browser runtime | Official `cognizant-ai-labs/agentic-web` `open-agentic/runtime/` (`Engine`, `RemoteRegistry`, `TraceBus`) | Sandbox & `/open-agentic/index.html` |
| H05 | Human interface | 9-tab React workbench (`Overview/Scans`, `Agents`, `Findings`, `Trust Graph`, `Policy Lab`, `Sandbox`, `Compare`, `AI Assistant`, `Settings`) | Vitest + Playwright E2E |
| H06 | Agent interaction | 3 agents (`agenttrust_assistant`, `risk_analyst`, `standard_guide`) backed by 4 read-only MCP tools at `/mcp` | `e2e_api_test.go` & Playwright E2E |
| H07 | External network compatibility | Pre-flight inspection + explicit consent + official browser runtime loading & calling external peers | `SandboxPanel.tsx` & `agenttrust.spec.ts` |
| H08 | LLM configuration | Browser-isolated BYOK settings (`sessionStorage` only; Ollama, LM Studio, vLLM, Gemini, OpenRouter/OpenAI-compatible) | `AssistantPanel.tsx` |
| H09 | Open source | Apache-2.0 `LICENSE` + public GitHub repository | `LICENSE` |
| H10 | Project description | Prepared in `submission/devpost-submission.md` | `submission/devpost-submission.md` |
| H11 | Demo video | Narration script (`submission/demo-script-2min.md`) & timed silent recording (`docs/demo-recording.webm`) | Add spoken voiceover & upload to YouTube |
| H12 | Screenshots | 6 live workbench screenshots (`submission/screenshots/01`–`06`) | Captured from live Vercel + Render UI |
| H13 | Functional demo | Public Vercel (`https://agenttrust-livid.vercel.app`) + Render (`https://agenttrust-api-vbtk.onrender.com`) deployment with UptimeRobot keep-alive | Verified live over public HTTPS |

## Open Agentic Web MVP Profile (`0.2` / `0.3`) Boundaries
1. **No Proprietary Format or Runtime:** `agenttrust.network.json` uses the official Neuro SAN-compatible schema and is compiled/checked by `tools/upstream-agentic-web/skills/agentify-website/scripts/build_network.mjs`.
2. **Resolved, Data-Only Public JSON:** Published JSON contains zero environment secrets, zero API keys, and zero unresolved local includes.
3. **Consent & Private Context (`sly_data`):** External peer contact requires explicit user approval; `sly_data` starts empty (`{}`) and cross-network forwarding is denied by default.
4. **Caller Inference Ownership:** BYOK keys stay in browser `sessionStorage` and are never transmitted to peer origins or stored in SQLite.
5. **Fail-Closed Validation:** Invalid manifests or Neuro SAN schema errors are rejected before model execution.
