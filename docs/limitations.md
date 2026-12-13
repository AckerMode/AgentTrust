# Known Limitations

1. **Static scanning cannot prove an agent is safe:** Observed configuration metrics summarize declared artifacts only.
2. **Prompt-injection heuristics can produce false positives:** Rules `AT-INST-001`..`003` are pattern indicators (`HEURISTIC`) requiring human review and never prove malicious intent.
3. **A valid schema does not prove the publisher is trustworthy:** Neuro SAN schema conformance validates structure, not intent or runtime integrity.
4. **CORS is not an authorization system:** `Access-Control-Allow-Origin` governs cross-origin browser readability, not trust or security authorization.
5. **A declared tool is not proof that it was executed:** The capability graph visualizes declared relationships, not observed runtime invocations.
6. **A published model configuration does not prove runtime enforcement:** Execution limits (`max_steps`, `max_execution_seconds`) in network JSON are declarative hints unless enforced by the executing runtime.
7. **A policy simulation cannot control a runtime outside AgentTrust:** Policy simulation evaluates deterministic rules; enforcement only applies inside AgentTrust-controlled runtimes or gateways.
8. **A signed artifact does not prove its behaviour is benign:** Provenance metadata only establishes publisher identity/integrity, not safety.
9. **Unsupported protocols are not considered passing:** Unassessed checks (e.g., active MCP tool probing in passive mode) reduce coverage rather than counting as passing checks.
