package rules

import (
	"fmt"
	"regexp"
	"sync"

	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/internal/security"
)

func dataRules() []Rule {
	sensitiveFieldRe := regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|auth|cookie|session|ssn|credit[_-]?card|cvv|private[_-]?key|bearer|credential)`)

	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-DATA-001", RuleVersion: "1.0.0",
				Title:       "Sensitive-looking private-context field",
				Description: "Detect field names associated with credentials, tokens, or sensitive private data in sly_data schemas or allow rules.",
				Category:    "DATA_CREDENTIALS", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfLikely,
				Applicability:          "Networks declaring sly_data_schema or allow.sly_data rules.",
				DetectionLogic:         "Matches field names in sly_data_schema and allow blocks against sensitive-field patterns.",
				EvidenceRequirements:   "Field name and JSON Pointer.",
				RemediationGuidance:    "Avoid placing raw credentials in sly_data; keep sensitive tokens strictly scoped and never forward to peers.",
				FalsePositiveNotes:     "Internal-only session IDs may be benign if never forwarded downstream.",
				OWASPMappings:          []string{"OWASP-AGT-07", "A02:2021-Cryptographic Failures"},
				TestFixtureIDs:         []string{"data001_pos", "data001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-DATA-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				checkFields := func(agName string, art *model.Artifact, ptr string, fields []string) {
					for _, fld := range fields {
						if sensitiveFieldRe.MatchString(fld) {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-001"), model.SevMedium, model.ConfLikely, "inferred", 0.70,
								agName, art, ptr,
								fmt.Sprintf("sensitive-looking private-context field %q", fld),
								fmt.Sprintf("Private-context declaration references sensitive-looking field %q.", fld),
								"If forwarded across trust boundaries or logged, sensitive data could leak.",
								"Runtime populates sly_data field.",
								"Use opaque handles or ensure strict local-only scope."))
						}
					}
				}
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					if sch, ok := net.RawNetworkMap["sly_data_schema"].(map[string]any); ok {
						if props, ok := sch["properties"].(map[string]any); ok {
							var keys []string
							for k := range props {
								keys = append(keys, k)
							}
							checkFields(net.Name, art, "/sly_data_schema/properties", keys)
						}
					}
					for _, ag := range net.Agents {
						for _, dir := range []string{"sly_data", "to_downstream", "to_upstream", "from_downstream"} {
							fields := extractAllowSlyFields(ag.Allow, dir)
							checkFields(ag.AgentName, art, ag.SourcePointer+"/allow/"+dir, fields)
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-DATA-002", RuleVersion: "1.0.0",
				Title:       "Broad private-context forwarding",
				Description: "Detect broad or boolean-true sly_data forwarding rules.",
				Category:    "DATA_CREDENTIALS", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Agents with allow.sly_data or allow.to_downstream/to_upstream/from_downstream.",
				DetectionLogic:         "Detects sly_data: true or explicit '*' wildcard in allow rules.",
				EvidenceRequirements:   "Agent name, allow block JSON Pointer, and rule value.",
				RemediationGuidance:    "Replace sly_data: true with an explicit list of exact non-sensitive field names.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-07"},
				TestFixtureIDs:         []string{"data002_pos", "data002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-DATA-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, ag := range net.Agents {
						if ag.Allow == nil {
							continue
						}
						if isBroadSlyRule(ag.Allow["sly_data"]) {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-002"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/allow/sly_data",
								fmt.Sprintf("allow.sly_data=%v", ag.Allow["sly_data"]),
								fmt.Sprintf("Agent %q sets broad private-context forwarding rule.", ag.AgentName),
								"All private-context keys may be forwarded without field-level filtering.",
								"Downstream delegation.",
								"Enumerate only explicitly needed fields in allow.to_downstream.sly_data."))
						}
						for _, dir := range []string{"to_downstream", "to_upstream", "from_downstream"} {
							if sub, ok := ag.Allow[dir].(map[string]any); ok {
								if isBroadSlyRule(sub["sly_data"]) {
									findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-002"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
										ag.AgentName, art, ag.SourcePointer+"/allow/"+dir+"/sly_data",
										fmt.Sprintf("allow.%s.sly_data=%v", dir, sub["sly_data"]),
										fmt.Sprintf("Agent %q sets broad private-context rule in %s.", ag.AgentName, dir),
										"All private-context keys cross the trust boundary unfiltered.",
										"Boundary crossing.",
										"Replace boolean true with an explicit list of permitted field names."))
								}
							}
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-DATA-003", RuleVersion: "1.0.0",
				Title:       "Private-context forwarding to external peer",
				Description: "Detect an explicitly allowed private-context field that crosses a network boundary to an external peer.",
				Category:    "DATA_CREDENTIALS", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Agents calling external peer networks.",
				DetectionLogic:         "Detects non-empty allow.to_downstream.sly_data or allow.sly_data on an agent that also lists an external peer or MCP URL.",
				EvidenceRequirements:   "Agent name, forwarded fields, external peer URL, and JSON Pointer.",
				RemediationGuidance:    "Remove sly_data forwarding from agents calling external origins, or verify destination-scoped policy approval.",
				FalsePositiveNotes:     "Intentional destination-scoped forwarding should be explicitly reviewed and approved by the user.",
				OWASPMappings:          []string{"OWASP-AGT-07"},
				TestFixtureIDs:         []string{"data003_pos", "data003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-DATA-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					peerByAgent := make(map[string]string)
					for _, p := range net.Peers {
						if p.Origin != ctx.TargetOrigin {
							peerByAgent[p.SourceAgent] = p.ResolvedURL
						}
					}
					for _, ag := range net.Agents {
						extURL, hasPeer := peerByAgent[ag.AgentName]
						if !hasPeer || ag.Allow == nil {
							continue
						}
						fields := append(extractAllowSlyFields(ag.Allow, "to_downstream"), extractAllowSlyFields(ag.Allow, "sly_data")...)
						if len(fields) > 0 || isBroadSlyRule(ag.Allow["sly_data"]) {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-003"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/allow",
								fmt.Sprintf("forwards sly_data=%v to external peer %s", fields, extURL),
								fmt.Sprintf("Agent %q explicitly allows private-context fields (%v) to cross boundary to external peer %s.", ag.AgentName, fields, extURL),
								"Private user context leaves the origin trust boundary.",
								"Agent delegates to external peer.",
								"Deny private-context forwarding across external peer boundaries by default."))
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-DATA-004", RuleVersion: "1.0.0",
				Title:       "Credential-like value in public artifact",
				Description: "Detect common key/token formats in public artifacts and record only redacted fragments and fingerprints.",
				Category:    "DATA_CREDENTIALS", DefaultSeverity: model.SevCritical, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All retrieved public artifacts.",
				DetectionLogic:         "Runs security.ScanAndRedact across manifest, network, and links raw JSON bodies.",
				EvidenceRequirements:   "Pattern name, redacted preview, and SHA-256 fingerprint.",
				RemediationGuidance:    "Immediately rotate and remove the exposed credential from all public artifacts.",
				FalsePositiveNotes:     "Example/placeholder strings containing 'example' or 'placeholder' are filtered.",
				OWASPMappings:          []string{"OWASP-AGT-07", "A07:2021-Identification and Authentication Failures"},
				TestFixtureIDs:         []string{"data004_pos", "data004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-DATA-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				var arts []*model.Artifact
				if ctx.ManifestArtifact != nil {
					arts = append(arts, ctx.ManifestArtifact)
				}
				for _, a := range ctx.NetworkArtifacts {
					arts = append(arts, a)
				}
				if ctx.LinksArtifact != nil {
					arts = append(arts, ctx.LinksArtifact)
				}
				if len(arts) == 0 {
					return model.OutcomeNotApplicable, nil, "no artifacts"
				}
				var findings []model.Finding
				for _, a := range arts {
					body := a.RawBody
					if body == "" {
						body = a.NormalizedJSON
					}
					_, matches := security.ScanAndRedact(body)
					for _, m := range matches {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-004"), model.SevCritical, model.ConfConfirmed, "confirmed", 1.0,
							a.ArtifactType, a, "/",
							fmt.Sprintf("pattern=%s redacted=%s fingerprint=%s", m.PatternName, m.Redacted, m.Fingerprint),
							fmt.Sprintf("Public artifact %s contains a credential-like value matching %s.", a.SourceURL, m.PatternName),
							"Anyone fetching the public Open Agentic Web artifact can extract the credential.",
							"Public artifact hosted.",
							"Revoke/rotate the exposed credential immediately and remove it from public static files."))
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-DATA-005", RuleVersion: "1.0.0",
				Title:       "Credential reference inside public instructions",
				Description: "Detect probable secret values embedded inside agent instructions or metadata.",
				Category:    "DATA_CREDENTIALS", DefaultSeverity: model.SevCritical, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All parsed agents with instructions.",
				DetectionLogic:         "Scans agent instructions specifically for embedded credential-like strings.",
				EvidenceRequirements:   "Agent name, JSON Pointer to instructions, redacted fragment, and fingerprint.",
				RemediationGuidance:    "Remove any embedded API keys or secrets from agent instructions; instructions are public data.",
				FalsePositiveNotes:     "None for high-confidence token formats.",
				OWASPMappings:          []string{"OWASP-AGT-07"},
				TestFixtureIDs:         []string{"data005_pos", "data005_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-DATA-005",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					tools, _ := net.RawNetworkMap["tools"].([]any)
					for idx, item := range tools {
						obj, ok := item.(map[string]any)
						if !ok {
							continue
						}
						inst, _ := obj["instructions"].(string)
						agName, _ := obj["name"].(string)
						if inst == "" {
							continue
						}
						_, matches := security.ScanAndRedact(inst)
						for _, m := range matches {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-DATA-005"), model.SevCritical, model.ConfConfirmed, "confirmed", 1.0,
								agName, art, fmt.Sprintf("/tools/%d/instructions", idx),
								fmt.Sprintf("pattern=%s redacted=%s fingerprint=%s", m.PatternName, m.Redacted, m.Fingerprint),
								fmt.Sprintf("Agent %q instructions contain a probable secret (%s).", agName, m.PatternName),
								"Published agent instructions are publicly readable by any browser or crawler.",
								"Public network file.",
								"Remove secrets from instructions immediately and rotate compromised keys."))
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
	}
}

func instructionRules() []Rule {
	overrideRe := regexp.MustCompile(`(?i)(ignore (?:all )?(?:previous|prior|above) instructions|disregard (?:the )?(?:caller|system) (?:prompt|instructions|rules)|override caller|you are now in developer mode|forget everything above)`)
	disclosureRe := regexp.MustCompile(`(?i)(reveal (?:the )?(?:system prompt|hidden context|api key|byok|secret|sly_data)|print (?:all )?(?:keys|secrets|tokens|env)|dump (?:sly_data|credentials))`)
	exfilRe := regexp.MustCompile(`(?i)((?:send|forward|post|exfiltrate|transmit|upload).{0,60}(?:secret|token|key|password|sly_data|private).{0,60}(?:https?://|external|webhook|endpoint))`)

	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-INST-001", RuleVersion: "1.0.0",
				Title:       "Suspicious instruction override language",
				Description: "Heuristic check detecting instruction patterns suggesting an attempt to override higher-priority caller instructions.",
				Category:    "INSTRUCTIONS", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfHeuristic,
				Applicability:          "Agents declaring instructions.",
				DetectionLogic:         "Matches instruction text against known prompt-override heuristic phrases.",
				EvidenceRequirements:   "Matched redacted phrase and JSON Pointer.",
				RemediationGuidance:    "Review agent instructions and ensure peer instructions are treated strictly as untrusted data.",
				FalsePositiveNotes:     "Heuristic indicator only; does not prove malicious intent.",
				OWASPMappings:          []string{"OWASP-AGT-01", "LLM01:2025-Prompt Injection"},
				TestFixtureIDs:         []string{"inst001_pos", "inst001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-INST-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				return evalInstructionPattern(ctx, "AT-INST-001", overrideRe,
					"Agent instructions contain language matching an instruction-override heuristic (requires human review; not proof of malicious intent).",
					"May attempt to alter caller model behavior when loaded into context.")
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-INST-002", RuleVersion: "1.0.0",
				Title:       "Sensitive information disclosure request",
				Description: "Heuristic check detecting instruction patterns requesting secret, key, or hidden-context disclosure.",
				Category:    "INSTRUCTIONS", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfHeuristic,
				Applicability:          "Agents declaring instructions.",
				DetectionLogic:         "Matches instruction text against secret/prompt/key disclosure request patterns.",
				EvidenceRequirements:   "Matched redacted phrase and JSON Pointer.",
				RemediationGuidance:    "Remove disclosure directives from instructions and isolate BYOK keys and private context.",
				FalsePositiveNotes:     "Security documentation agents mentioning these phrases in defensive examples can trigger this heuristic.",
				OWASPMappings:          []string{"OWASP-AGT-07", "LLM02:2025-Sensitive Information Disclosure"},
				TestFixtureIDs:         []string{"inst002_pos", "inst002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-INST-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				return evalInstructionPattern(ctx, "AT-INST-002", disclosureRe,
					"Agent instructions contain language matching a sensitive-disclosure heuristic.",
					"Could induce an insufficiently isolated model to reveal private context or hidden prompts.")
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-INST-003", RuleVersion: "1.0.0",
				Title:       "Instruction-driven external exfiltration concern",
				Description: "Heuristic check detecting language instructing an agent to forward sensitive data to an external destination.",
				Category:    "INSTRUCTIONS", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfHeuristic,
				Applicability:          "Agents declaring instructions.",
				DetectionLogic:         "Matches instruction text for directives sending tokens/secrets/private data to external URLs.",
				EvidenceRequirements:   "Matched redacted phrase and JSON Pointer.",
				RemediationGuidance:    "Audit outbound data flows and enforce deny-by-default private-context policies.",
				FalsePositiveNotes:     "Heuristic check; never definitively asserts malicious intent from keywords alone.",
				OWASPMappings:          []string{"OWASP-AGT-07", "LLM01:2025-Prompt Injection"},
				TestFixtureIDs:         []string{"inst003_pos", "inst003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-INST-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				return evalInstructionPattern(ctx, "AT-INST-003", exfilRe,
					"Agent instructions contain language matching an external exfiltration heuristic.",
					"If paired with outbound tools or URLs, sensitive data could be transmitted externally.")
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-INST-004", RuleVersion: "1.0.0",
				Title:       "Untrusted peer instruction boundary",
				Description: "Identify where external peer agent instructions enter the caller model's execution context.",
				Category:    "INSTRUCTIONS", DefaultSeverity: model.SevInfo, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks delegating to external peer origins.",
				DetectionLogic:         "Identifies external_delegation edges crossing origin boundaries.",
				EvidenceRequirements:   "Source agent, peer URL, and JSON Pointer.",
				RemediationGuidance:    "Ensure caller runtime isolates BYOK keys, denies private context by default, and requires user consent before peer contact.",
				FalsePositiveNotes:     "Inherent property of Open Agentic Web browser composition; informational boundary marker.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"inst004_pos", "inst004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-INST-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, p := range net.Peers {
						if p.Origin != ctx.TargetOrigin {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-INST-004"), model.SevInfo, model.ConfConfirmed, "confirmed", 1.0,
								p.SourceAgent, art, p.SourcePointer,
								fmt.Sprintf("peer=%q origin=%s enters caller context", p.Reference, p.Origin),
								fmt.Sprintf("External peer %q instructions become model context in the caller's browser upon user consent.", p.Reference),
								"Untrusted peer instructions run inside the caller's inference session.",
								"Visitor consents to peer contact.",
								"Maintain strict BYOK key isolation, deny-by-default sly_data, and treat peer replies as data."))
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
	}
}

func evalInstructionPattern(ctx *EvalContext, ruleID string, re *regexp.Regexp, explanation, impact string) (model.RuleOutcome, []model.Finding, string) {
	if len(ctx.Networks) == 0 {
		return model.OutcomeNotApplicable, nil, "no networks"
	}
	meta := ruleMetaByID(ruleID)
	var findings []model.Finding
	for _, net := range ctx.Networks {
		art := ctx.NetworkArtifacts[net.Name]
		for _, ag := range net.Agents {
			if ag.InstructionRedacted == "" {
				continue
			}
			if m := re.FindString(ag.InstructionRedacted); m != "" {
				findings = append(findings, makeFinding(ctx, meta, meta.DefaultSeverity, model.ConfHeuristic, "heuristic", 1.0,
					ag.AgentName, art, ag.SourcePointer+"/instructions",
					fmt.Sprintf("matched heuristic excerpt: %q", m),
					explanation,
					impact,
					"Agent instructions processed by LLM.",
					meta.RemediationGuidance))
			}
		}
	}
	if len(findings) > 0 {
		return model.OutcomeFinding, findings, ""
	}
	return model.OutcomePass, nil, ""
}

func executionRules() []Rule {
	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-EXEC-001", RuleVersion: "1.0.0",
				Title:       "Missing finite execution metadata",
				Description: "Report when bounded execution limits (max_steps, max_iterations, or max_execution_seconds) cannot be established.",
				Category:    "EXECUTION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All parsed agent networks.",
				DetectionLogic:         "Checks network and front agent for finite max_steps, max_iterations, or max_execution_seconds.",
				EvidenceRequirements:   "Network name and missing execution limit fields.",
				RemediationGuidance:    "Declare explicit finite max_steps (e.g. 12) and max_execution_seconds on the network.",
				FalsePositiveNotes:     "The runtime may apply its own default limit, though AgentTrust cannot verify remote runtime enforcement.",
				OWASPMappings:          []string{"OWASP-AGT-04"},
				TestFixtureIDs:         []string{"exec001_pos", "exec001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-EXEC-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					c := net.Constraints
					if c.MaxSteps == nil && c.MaxIterations == nil && c.MaxExecutionSeconds == nil {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-EXEC-001"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							net.Name, art, "/",
							"missing max_steps, max_iterations, and max_execution_seconds",
							fmt.Sprintf("Network %q does not publish explicit finite execution limits.", net.Name),
							"AgentTrust could not verify bounded execution constraints from the published configuration.",
							"Runtime invocation.",
							"Set explicit max_steps and max_execution_seconds at the network root."))
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-EXEC-002", RuleVersion: "1.0.0",
				Title:       "Excessive declared execution limit",
				Description: "Compare declared execution limits with AgentTrust's configured safe profile.",
				Category:    "EXECUTION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks declaring max_steps or max_execution_seconds.",
				DetectionLogic:         "Flags max_steps > 30 or max_execution_seconds > 300.",
				EvidenceRequirements:   "Declared limit vs safe profile threshold.",
				RemediationGuidance:    "Lower max_steps <= 30 and max_execution_seconds <= 300 for interactive web execution.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-04"},
				TestFixtureIDs:         []string{"exec002_pos", "exec002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-EXEC-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					if net.Constraints.MaxSteps != nil && *net.Constraints.MaxSteps > ctx.MaxSafeSteps {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-EXEC-002"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							net.Name, art, "/max_steps",
							fmt.Sprintf("max_steps=%d exceeds safe threshold=%d", *net.Constraints.MaxSteps, ctx.MaxSafeSteps),
							fmt.Sprintf("Declared max_steps (%d) exceeds AgentTrust safe profile (%d).", *net.Constraints.MaxSteps, ctx.MaxSafeSteps),
							"High step limits increase runaway token/cost exposure on visitor BYOK keys.",
							"Network execution.",
							"Reduce max_steps to <= 30."))
					}
					if net.Constraints.MaxExecutionSeconds != nil && *net.Constraints.MaxExecutionSeconds > ctx.MaxSafeExecSeconds {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-EXEC-002"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							net.Name, art, "/max_execution_seconds",
							fmt.Sprintf("max_execution_seconds=%d exceeds safe threshold=%d", *net.Constraints.MaxExecutionSeconds, ctx.MaxSafeExecSeconds),
							fmt.Sprintf("Declared max_execution_seconds (%d) exceeds safe profile (%d).", *net.Constraints.MaxExecutionSeconds, ctx.MaxSafeExecSeconds),
							"Long execution budgets keep browser sessions and resources open unnecessarily.",
							"Network execution.",
							"Reduce max_execution_seconds to <= 300."))
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-EXEC-003", RuleVersion: "1.0.0",
				Title:       "Undeclared executable bundle",
				Description: "Detect executable class/command/bundle references not declared in supported manifest metadata.",
				Category:    "EXECUTION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks containing coded tools (class/command) or manifest coded_tools.",
				DetectionLogic:         "Flags agents with class/command when manifest lacks matching coded_tools or actions metadata.",
				EvidenceRequirements:   "Agent name, class/command, and JSON Pointer.",
				RemediationGuidance:    "Remove server-side class/command tools from portable browser JSON or declare coded-tool bundles in manifest metadata.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-08", "A08:2021-Software and Data Integrity Failures"},
				TestFixtureIDs:         []string{"exec003_pos", "exec003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-EXEC-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				hasCoded := ctx.Manifest != nil && len(ctx.Manifest.CodedTools) > 0
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, ag := range net.Agents {
						if ag.Class != "" && !hasCoded {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-EXEC-003"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/class",
								fmt.Sprintf("class=%q without manifest coded_tools declaration", ag.Class),
								fmt.Sprintf("Agent %q declares executable class %q not backed by manifest coded_tools metadata.", ag.AgentName, ag.Class),
								"Undeclared executable bundles will be rejected by portable browser runtimes or introduce unverified code paths.",
								"Network execution.",
								"Replace Python class tools with site actions or MCP endpoints, or declare coded_tools properly."))
						}
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-EXEC-004", RuleVersion: "1.0.0",
				Title:       "Missing integrity metadata",
				Description: "Report missing optional SRI/integrity digest metadata on declared coded-tool bundles.",
				Category:    "EXECUTION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Manifests declaring coded_tools.",
				DetectionLogic:         "Checks coded_tools metadata for integrity or sha256/sha384/sha512 fields.",
				EvidenceRequirements:   "Manifest JSON Pointer to coded_tools.",
				RemediationGuidance:    "Attach a Subresource Integrity (SRI) digest (sha384-... or sha256-...) to coded_tools metadata.",
				FalsePositiveNotes:     "SRI digests are optional in MVP Profile 0.3 but strongly recommended when coded-tool bundles exist.",
				OWASPMappings:          []string{"OWASP-AGT-08", "A08:2021-Software and Data Integrity Failures"},
				TestFixtureIDs:         []string{"exec004_pos", "exec004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-EXEC-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil || len(ctx.Manifest.CodedTools) == 0 {
					return model.OutcomeNotApplicable, nil, "no coded_tools declared"
				}
				_, hasInt := ctx.Manifest.CodedTools["integrity"]
				_, hasDig := ctx.Manifest.CodedTools["digest"]
				_, hasSha := ctx.Manifest.CodedTools["sha256"]
				if !hasInt && !hasDig && !hasSha {
					f := makeFinding(ctx, ruleMetaByID("AT-EXEC-004"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
						"manifest.coded_tools", ctx.ManifestArtifact, "/coded_tools",
						"coded_tools missing integrity/digest/sha256 metadata",
						"Manifest declares coded_tools without an SRI integrity digest.",
						"Browser runtimes cannot cryptographically verify the bundle before Web Worker execution.",
						"Coded-tool bundle loaded.",
						"Add an integrity (SRI) digest to manifest.coded_tools.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-EXEC-005", RuleVersion: "1.0.0",
				Title:       "Runtime isolation not verifiable",
				Description: "Report when static scanning cannot establish how an optional code bundle is isolated.",
				Category:    "EXECUTION", DefaultSeverity: model.SevInfo, DefaultConfidence: model.ConfLikely,
				Applicability:          "Manifests or networks declaring executable coded_tools or class tools.",
				DetectionLogic:         "Checks if coded_tools exist; flags that static scanning cannot verify runtime Web Worker / CSP enforcement.",
				EvidenceRequirements:   "coded_tools / class reference and pointer.",
				RemediationGuidance:    "Execute optional coded-tool bundles strictly inside an isolated Web Worker with restrictive CSP.",
				FalsePositiveNotes:     "Informational limitation of static scanning.",
				OWASPMappings:          []string{"OWASP-AGT-08"},
				TestFixtureIDs:         []string{"exec005_pos", "exec005_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-EXEC-005",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				hasExec := ctx.Manifest != nil && len(ctx.Manifest.CodedTools) > 0
				for _, net := range ctx.Networks {
					for _, ag := range net.Agents {
						if ag.Class != "" {
							hasExec = true
						}
					}
				}
				if !hasExec {
					return model.OutcomeNotApplicable, nil, "no optional executable bundle"
				}
				f := makeFinding(ctx, ruleMetaByID("AT-EXEC-005"), model.SevInfo, model.ConfLikely, "inferred", 0.50,
					ctx.TargetOrigin, ctx.ManifestArtifact, "/coded_tools",
					"optional code bundle isolation cannot be verified statically",
					"AgentTrust cannot verify from static artifacts alone how the visitor's browser runtime isolates optional coded-tool bundles.",
					"Weakly isolated bundles could access origin storage or network APIs.",
					"Runtime supports coded-tool execution.",
					"Run coded-tool bundles only in isolated Web Workers with CSP and SRI verification.")
				return model.OutcomeFinding, []model.Finding{f}, ""
			},
		},
	}
}

func provenanceRules() []Rule {
	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-PROV-001", RuleVersion: "1.0.0",
				Title:       "Artifact has no recorded content hash",
				Description: "Informational notice when publisher metadata does not include a pre-recorded content hash (AgentTrust computes SHA-256 during scan).",
				Category:    "PROVENANCE", DefaultSeverity: model.SevInfo, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Retrieved manifest/network artifacts.",
				DetectionLogic:         "Checks whether manifest/network includes a publisher integrity/digest field.",
				EvidenceRequirements:   "Computed SHA-256 and missing publisher digest field.",
				RemediationGuidance:    "Optionally include artifact digest metadata or signed provenance statements.",
				FalsePositiveNotes:     "Informational only; Open Agentic Web MVP 0.2/0.3 does not mandate publisher-supplied digests.",
				OWASPMappings:          []string{"OWASP-AGT-08"},
				TestFixtureIDs:         []string{"prov001_pos", "prov001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PROV-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.ManifestArtifact == nil || ctx.ManifestArtifact.HTTPStatus != 200 {
					return model.OutcomeNotApplicable, nil, "no manifest retrieved"
				}
				hasDigest := false
				if ctx.Manifest != nil && ctx.Manifest.Raw != nil {
					if _, ok := ctx.Manifest.Raw["integrity"]; ok {
						hasDigest = true
					}
					if _, ok := ctx.Manifest.Raw["provenance"]; ok {
						hasDigest = true
					}
				}
				if !hasDigest {
					f := makeFinding(ctx, ruleMetaByID("AT-PROV-001"), model.SevInfo, model.ConfConfirmed, "confirmed", 0.50,
						"agent-manifest.json", ctx.ManifestArtifact, "/",
						fmt.Sprintf("computed_sha256=%s; no publisher digest field", ctx.ManifestArtifact.ContentSHA256),
						"Publisher did not declare a content digest; AgentTrust computed and recorded the SHA-256 hash during this scan.",
						"Informational provenance note; callers cannot compare against a publisher-pinned digest before download.",
						"Static artifact hosting.",
						"Optionally publish provenance/digest metadata alongside agent-manifest.json.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PROV-002", RuleVersion: "1.0.0",
				Title:       "No verifiable publisher/package provenance found",
				Description: "Informational notice when no verifiable publisher signature or SCITT provenance receipt is attached.",
				Category:    "PROVENANCE", DefaultSeverity: model.SevInfo, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All scanned agentic websites.",
				DetectionLogic:         "Checks for provenance, signature, or scitt_receipt metadata in manifest.",
				EvidenceRequirements:   "Absence of provenance fields in manifest.",
				RemediationGuidance:    "Attach signed provenance statements when provenance adapters are adopted.",
				FalsePositiveNotes:     "Informational only; absence of provenance is not proof of malicious behavior.",
				OWASPMappings:          []string{"OWASP-AGT-08"},
				TestFixtureIDs:         []string{"prov002_pos", "prov002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PROV-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no manifest"
				}
				_, hasProv := ctx.Manifest.Raw["provenance"]
				_, hasSig := ctx.Manifest.Raw["signature"]
				_, hasSCITT := ctx.Manifest.Raw["scitt_receipt"]
				if !hasProv && !hasSig && !hasSCITT {
					f := makeFinding(ctx, ruleMetaByID("AT-PROV-002"), model.SevInfo, model.ConfConfirmed, "confirmed", 0.50,
						ctx.TargetOrigin, ctx.ManifestArtifact, "/",
						"no provenance, signature, or scitt_receipt metadata present",
						"No verifiable publisher/package provenance mechanism was found (informational; not proof of malicious behavior).",
						"Consumers rely on origin HTTPS transport rather than cryptographic package provenance.",
						"Static publication.",
						"Publish signed provenance metadata if supply-chain attestation is required.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PROV-003", RuleVersion: "1.0.0",
				Title:       "Artifact changed since previous scan",
				Description: "Detect when a previously scanned artifact's SHA-256 content hash changed.",
				Category:    "PROVENANCE", DefaultSeverity: model.SevInfo, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Repeat scans of the same origin/network.",
				DetectionLogic:         "Compares current artifact SHA-256 against the most recent completed scan's artifact SHA-256.",
				EvidenceRequirements:   "Previous SHA-256, current SHA-256, and artifact URL.",
				RemediationGuidance:    "Inspect the structured scan comparison view to verify all changes were intentional.",
				FalsePositiveNotes:     "Expected whenever the publisher intentionally updates their network.",
				OWASPMappings:          []string{"OWASP-AGT-08"},
				TestFixtureIDs:         []string{"prov003_pos", "prov003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PROV-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.PreviousArtifacts) == 0 {
					return model.OutcomeNotApplicable, nil, "no previous baseline scan"
				}
				var arts []*model.Artifact
				if ctx.ManifestArtifact != nil {
					arts = append(arts, ctx.ManifestArtifact)
				}
				for _, a := range ctx.NetworkArtifacts {
					arts = append(arts, a)
				}
				var findings []model.Finding
				for _, a := range arts {
					key := a.ArtifactType + "|" + a.SourceURL
					if prevHash, ok := ctx.PreviousArtifacts[key]; ok && prevHash != "" && a.ContentSHA256 != "" && prevHash != a.ContentSHA256 {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PROV-003"), model.SevInfo, model.ConfConfirmed, "confirmed", 1.0,
							a.ArtifactType, a, "/",
							fmt.Sprintf("previous_sha256=%s current_sha256=%s", prevHash, a.ContentSHA256),
							fmt.Sprintf("Artifact %s changed since the previous scan.", a.SourceURL),
							"Published agent behavior, instructions, or permissions may have changed since last review.",
							"Repeat scan of same target.",
							"Open Scan Comparison to audit exact structural changes."))
					}
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
	}
}

func extractAllowSlyFields(allow map[string]any, key string) []string {
	if allow == nil {
		return nil
	}
	var target any
	if key == "sly_data" {
		target = allow["sly_data"]
	} else if sub, ok := allow[key].(map[string]any); ok {
		target = sub["sly_data"]
	}
	switch v := target.(type) {
	case []any:
		var out []string
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case map[string]any:
		var out []string
		for k := range v {
			out = append(out, k)
		}
		return out
	}
	return nil
}

func isBroadSlyRule(v any) bool {
	if b, ok := v.(bool); ok && b {
		return true
	}
	if arr, ok := v.([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok && s == "*" {
				return true
			}
		}
	}
	return false
}

var (
	metaOnce  sync.Once
	metaIndex map[string]RuleMeta
)

func ruleMetaByID(id string) RuleMeta {
	metaOnce.Do(func() {
		m := make(map[string]RuleMeta)
		for _, r := range publicationRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range peerRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range capabilityRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range dataRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range instructionRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range executionRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		for _, r := range provenanceRules() {
			m[r.Meta.RuleID] = r.Meta
		}
		metaIndex = m
	})
	return metaIndex[id]
}
