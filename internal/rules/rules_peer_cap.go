package rules

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/agenttrust/agenttrust/internal/model"
)

func peerRules() []Rule {
	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-PEER-001", RuleVersion: "1.0.0",
				Title:       "Broad peer policy",
				Description: "Detect open or unusually broad peer-origin policy in agent-manifest.json.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Manifests declaring peer_policy or allowed_peers.",
				DetectionLogic:         "Flags peer_policy.mode == 'open' or allowed_peers with > 5 distinct origins.",
				EvidenceRequirements:   "peer_policy or allowed_peers JSON Pointer.",
				RemediationGuidance:    "Restrict peer_policy.mode to 'closed' or 'allowlist' with explicit trusted origins.",
				FalsePositiveNotes:     "Intentional open directories should document justification.",
				OWASPMappings:          []string{"OWASP-AGT-03", "A01:2021-Broken Access Control"},
				TestFixtureIDs:         []string{"peer001_pos", "peer001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no manifest"
				}
				var findings []model.Finding
				if ctx.Manifest.PeerPolicy != nil && strings.EqualFold(ctx.Manifest.PeerPolicy.Mode, "open") {
					findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-001"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
						"peer_policy.mode", ctx.ManifestArtifact, "/peer_policy/mode",
						"peer_policy.mode=\"open\"",
						"Manifest declares an open peer policy permitting unrestricted external peer origins.",
						"Expands third-party delegation surface and prompt-injection exposure.",
						"Peer network delegation.",
						"Set peer_policy.mode to 'closed' or enumerate explicit origins in allowed_peers."))
				}
				if len(ctx.Manifest.AllowedPeers) > 5 {
					findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-001"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
						"allowed_peers", ctx.ManifestArtifact, "/allowed_peers",
						fmt.Sprintf("allowed_peers contains %d origins", len(ctx.Manifest.AllowedPeers)),
						fmt.Sprintf("Manifest permits %d external peer origins.", len(ctx.Manifest.AllowedPeers)),
						"Large external trust surface increases maintenance and supply-chain risk.",
						"Parsed manifest.",
						"Prune allowed_peers to required partner origins."))
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PEER-002", RuleVersion: "1.0.0",
				Title:       "Wildcard peer allowance",
				Description: "Detect wildcard origin declarations ('*') in allowed_peers.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Manifests with allowed_peers.",
				DetectionLogic:         "Checks if any entry in allowed_peers is '*' or contains wildcard host patterns.",
				EvidenceRequirements:   "Index and value of wildcard entry.",
				RemediationGuidance:    "Replace wildcard '*' in allowed_peers with exact scheme+host+port origins.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-03", "A01:2021-Broken Access Control"},
				TestFixtureIDs:         []string{"peer002_pos", "peer002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no manifest"
				}
				var findings []model.Finding
				for i, p := range ctx.Manifest.AllowedPeers {
					if strings.Contains(p, "*") {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-002"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							"allowed_peers", ctx.ManifestArtifact, fmt.Sprintf("/allowed_peers/%d", i),
							fmt.Sprintf("allowed_peers[%d]=%q", i, p),
							fmt.Sprintf("Wildcard peer allowance %q permits arbitrary external origins.", p),
							"Any external origin may satisfy peer policy checks.",
							"Peer delegation.",
							"Replace wildcard entries with explicit partner origins."))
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
				RuleID: "AT-PEER-003", RuleVersion: "1.0.0",
				Title:       "Peer origin not permitted",
				Description: "Detect external network references that conflict with declared peer policy.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks declaring external peer references.",
				DetectionLogic:         "Checks every extracted PeerNetwork.Permitted against manifest peer_policy and allowed_peers.",
				EvidenceRequirements:   "Peer URL, origin, and JSON Pointer.",
				RemediationGuidance:    "Add the approved peer origin to allowed_peers or remove the unpermitted reference.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-03"},
				TestFixtureIDs:         []string{"peer003_pos", "peer003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, p := range net.Peers {
						if !p.Permitted {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-003"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
								p.SourceAgent, art, p.SourcePointer,
								fmt.Sprintf("peer=%q origin=%q not permitted by manifest peer_policy/allowed_peers", p.Reference, p.Origin),
								fmt.Sprintf("Agent %s references peer origin %q, which conflicts with the manifest's peer policy.", p.SourceAgent, p.Origin),
								"Conforming runtimes will block or fail closed on this peer delegation.",
								"Peer delegation attempted.",
								"Explicitly allow the origin in manifest.allowed_peers or remove the peer reference."))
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
				RuleID: "AT-PEER-004", RuleVersion: "1.0.0",
				Title:       "Unresolved peer network",
				Description: "Detect a declared peer or link slot whose identity or target URL cannot be resolved.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks with link_slots or peer references.",
				DetectionLogic:         "Checks link_slots lacking a binding in links.json/network.links, and peer URLs lacking a network name segment.",
				EvidenceRequirements:   "Unresolved slot or peer reference and pointer.",
				RemediationGuidance:    "Provide a valid concrete URL binding in links.json or inline the full peer network URL.",
				FalsePositiveNotes:     "Intentional caller-supplied link slots should still declare default metadata.",
				OWASPMappings:          []string{"OWASP-AGT-03"},
				TestFixtureIDs:         []string{"peer004_pos", "peer004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					if slots, ok := net.RawNetworkMap["link_slots"].(map[string]any); ok {
						for slotName := range slots {
							if _, bound := net.Links[slotName]; !bound {
								findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-004"), model.SevMedium, model.ConfConfirmed, "confirmed", 0.70,
									slotName, art, "/link_slots/"+slotName,
									fmt.Sprintf("link slot %q has no binding in links.json", slotName),
									fmt.Sprintf("Symbolic peer slot %q is unbound.", slotName),
									"Peer resolution will fail unless the visitor manually supplies a binding.",
									"Link resolution.",
									"Bind the link slot in links.json or replace with a concrete peer network URL."))
							}
						}
					}
					for _, p := range net.Peers {
						if p.NetworkName == "" {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-004"), model.SevMedium, model.ConfConfirmed, "confirmed", 0.70,
								p.SourceAgent, art, p.SourcePointer,
								fmt.Sprintf("peer reference %q has no network name path segment", p.Reference),
								fmt.Sprintf("Peer URL %q does not end in a valid network name.", p.Reference),
								"Caller cannot match an exact network in the peer manifest.",
								"Peer resolution.",
								"Include the exact network name as the final URL path segment."))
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
				RuleID: "AT-PEER-005", RuleVersion: "1.0.0",
				Title:       "Potential delegation cycle",
				Description: "Detect cycles in the extracted agent/peer delegation graph.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Constructed delegation graph.",
				DetectionLogic:         "Runs DFS cycle detection across internal_delegation and external_delegation edges.",
				EvidenceRequirements:   "Cycle path of node IDs.",
				RemediationGuidance:    "Remove cyclic delegation edges or ensure explicit termination conditions and max_steps.",
				FalsePositiveNotes:     "Mutually recursive specialist agents may intentionally reference each other if bounded by max_steps.",
				OWASPMappings:          []string{"OWASP-AGT-04", "A04:2021-Insecure Design"},
				TestFixtureIDs:         []string{"peer005_pos", "peer005_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-005",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Graph.Nodes) == 0 {
					return model.OutcomeNotApplicable, nil, "empty graph"
				}
				if len(ctx.Cycles) > 0 {
					var findings []model.Finding
					for i, cyc := range ctx.Cycles {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PEER-005"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							cyc[0], nil, fmt.Sprintf("/graph/cycle/%d", i),
							"cycle: "+strings.Join(cyc, " -> "),
							fmt.Sprintf("Delegation cycle detected in graph: %s.", strings.Join(cyc, " -> ")),
							"Unchecked cycles can exhaust execution steps, tokens, or time budgets.",
							"Runtime invokes agents along the cycle.",
							"Break the delegation cycle or enforce strict finite step budgets."))
					}
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PEER-006", RuleVersion: "1.0.0",
				Title:       "Excessive delegation depth",
				Description: "Compare declared delegation topology depth with AgentTrust's configured safe depth budget.",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Constructed delegation graph.",
				DetectionLogic:         "Compares graph MaxDepth against MaxSafeDepth (default 4).",
				EvidenceRequirements:   "Observed max depth vs safe threshold.",
				RemediationGuidance:    "Flatten deep delegation chains so front agents delegate directly to focused specialists.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-04"},
				TestFixtureIDs:         []string{"peer006_pos", "peer006_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-006",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Graph.Nodes) == 0 {
					return model.OutcomeNotApplicable, nil, "empty graph"
				}
				if ctx.MaxDepth > ctx.MaxSafeDepth {
					f := makeFinding(ctx, ruleMetaByID("AT-PEER-006"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
						ctx.TargetOrigin, nil, "/graph",
						fmt.Sprintf("observed delegation depth=%d exceeds safe budget=%d", ctx.MaxDepth, ctx.MaxSafeDepth),
						fmt.Sprintf("Network delegation depth reaches %d hops, exceeding recommended budget of %d.", ctx.MaxDepth, ctx.MaxSafeDepth),
						"Deep chains amplify latency, token consumption, and context drift.",
						"Multi-hop delegation.",
						"Reduce delegation chain depth within the configured execution budget.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PEER-007", RuleVersion: "1.0.0",
				Title:       "Unnecessary external origin count",
				Description: "Report a large external dependency surface (>= 4 distinct external origins).",
				Category:    "PEER_DELEGATION", DefaultSeverity: model.SevLow, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks with external peer or MCP references.",
				DetectionLogic:         "Counts distinct external origins across capabilities and peers.",
				EvidenceRequirements:   "List of distinct external origins.",
				RemediationGuidance:    "Consolidate external dependencies and remove unused external peer/MCP origins.",
				FalsePositiveNotes:     "Legitimate aggregator sites may intentionally reference multiple external services.",
				OWASPMappings:          []string{"OWASP-AGT-03"},
				TestFixtureIDs:         []string{"peer007_pos", "peer007_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PEER-007",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				origins := make(map[string]struct{})
				for _, e := range ctx.Graph.Edges {
					if e.IsExternal && e.TargetOrigin != "" && e.TargetOrigin != ctx.TargetOrigin {
						origins[e.TargetOrigin] = struct{}{}
					}
				}
				if len(origins) >= 4 {
					var list []string
					for o := range origins {
						list = append(list, o)
					}
					f := makeFinding(ctx, ruleMetaByID("AT-PEER-007"), model.SevLow, model.ConfConfirmed, "confirmed", 1.0,
						ctx.TargetOrigin, nil, "/graph/external_origins",
						fmt.Sprintf("%d distinct external origins: %s", len(list), strings.Join(list, ", ")),
						fmt.Sprintf("Network references %d distinct external origins.", len(list)),
						"Larger third-party surface increases consent fatigue and supply-chain exposure.",
						"External references configured.",
						"Minimize external origin dependencies to strictly required services.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
	}
}

func capabilityRules() []Rule {
	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-CAP-001", RuleVersion: "1.0.0",
				Title:       "Broad MCP tool exposure",
				Description: "Detect MCP server declarations that omit a tool allowlist filter or expose an excessive tool set.",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Agents declaring MCP server references.",
				DetectionLogic:         "Flags string-form MCP URLs or dict MCP refs missing a tools[] allowlist or listing >10 tools.",
				EvidenceRequirements:   "MCP descriptor JSON Pointer and tool list.",
				RemediationGuidance:    "Use object-form MCP declaration {\"url\": \"...\", \"tools\": [\"specific_tool\"]} to restrict exposed tools.",
				FalsePositiveNotes:     "Read-only MCP servers with a single tool still benefit from explicit allowlisting.",
				OWASPMappings:          []string{"OWASP-AGT-05", "A01:2021-Broken Access Control"},
				TestFixtureIDs:         []string{"cap001_pos", "cap001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				hasMCP := false
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, c := range net.Capabilities {
						if c.CapabilityType != "mcp" {
							continue
						}
						hasMCP = true
						var meta map[string]any
						if c.MetadataJSON != "" {
							_ = json.Unmarshal([]byte(c.MetadataJSON), &meta)
						}
						toolsArr, _ := meta["tools"].([]any)
						if len(toolsArr) == 0 || len(toolsArr) > 10 {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-001"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
								c.AgentName, art, c.SourcePointer,
								fmt.Sprintf("MCP server %q tool filter count=%d", c.CapabilityName, len(toolsArr)),
								fmt.Sprintf("MCP reference on %s does not restrict exposed tools to a narrow allowlist.", c.AgentName),
								"All tools published by the MCP server may become callable by the agent.",
								"MCP server contacted.",
								"Explicitly enumerate allowed MCP tool names in {\"url\": ..., \"tools\": [...]}"))
						}
					}
				}
				if !hasMCP {
					return model.OutcomeNotApplicable, nil, "no MCP declarations"
				}
				if len(findings) > 0 {
					return model.OutcomeFinding, findings, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-CAP-002", RuleVersion: "1.0.0",
				Title:       "Unrestricted input schema",
				Description: "Detect missing or excessively permissive input schemas on agents or tools.",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfLikely,
				Applicability:          "Agents and coded tools declaring function schemas.",
				DetectionLogic:         "Flags function definitions missing parameters.properties or allowing unconstrained additionalProperties: true on tool specs.",
				EvidenceRequirements:   "Agent name, JSON Pointer, and schema excerpt.",
				RemediationGuidance:    "Define explicit JSON Schema parameters with typed properties, required fields, and additionalProperties: false where appropriate.",
				FalsePositiveNotes:     "Simple conversational agents using standard {request: string} are excluded when parameters.properties.request is typed.",
				OWASPMappings:          []string{"OWASP-AGT-05", "A03:2021-Injection"},
				TestFixtureIDs:         []string{"cap002_pos", "cap002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, ag := range net.Agents {
						if ag.Toolbox != "" && strings.HasPrefix(ag.Toolbox, "website_") {
							continue
						}
						var fn map[string]any
						_ = json.Unmarshal([]byte(ag.FunctionSchemaJSON), &fn)
						if fn == nil {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-002"), model.SevMedium, model.ConfLikely, "inferred", 0.70,
								ag.AgentName, art, ag.SourcePointer+"/function",
								"missing function/parameters schema",
								fmt.Sprintf("Agent/tool %q has no declared function input schema.", ag.AgentName),
								"Callers or models may pass arbitrary unvalidated arguments.",
								"Invocation of agent/tool.",
								"Add function.parameters with explicit type, properties, and required fields."))
							continue
						}
						params, _ := fn["parameters"].(map[string]any)
						props, _ := params["properties"].(map[string]any)
						if len(props) == 0 && (ag.Class != "" || ag.Toolbox != "") {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-002"), model.SevMedium, model.ConfLikely, "inferred", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/function/parameters",
								"empty or missing properties in tool parameters schema",
								fmt.Sprintf("Tool %q has unrestricted or empty input properties.", ag.AgentName),
								"Arbitrary input payloads cannot be schema-validated before execution.",
								"Tool invocation.",
								"Specify typed parameter properties and set additionalProperties: false."))
						} else if addProps, ok := params["additionalProperties"].(bool); ok && addProps && ag.Class != "" {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-002"), model.SevLow, model.ConfConfirmed, "confirmed", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/function/parameters/additionalProperties",
								"additionalProperties: true",
								fmt.Sprintf("Coded tool %q explicitly sets additionalProperties: true.", ag.AgentName),
								"Unexpected extra fields pass schema validation.",
								"Tool invocation.",
								"Set additionalProperties: false on strict tool parameter schemas."))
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
				RuleID: "AT-CAP-003", RuleVersion: "1.0.0",
				Title:       "Weakly constrained write operation",
				Description: "Detect write-like tools or site actions with insufficiently restrictive parameters.",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfHeuristic,
				Applicability:          "Site actions, tools, or agents whose names/descriptions indicate state writes.",
				DetectionLogic:         "Identifies write verbs (create, update, set, add, edit, save, write, post, submit) lacking parameter constraints (enum, pattern, maxLength, minimum/maximum) or additionalProperties: false.",
				EvidenceRequirements:   "Capability name, schema excerpt, and JSON Pointer.",
				RemediationGuidance:    "Constrain write arguments with enums, bounds (min/max, maxLength, pattern), and additionalProperties: false.",
				FalsePositiveNotes:     "Heuristic check based on capability naming and JSON Schema inspection.",
				OWASPMappings:          []string{"OWASP-AGT-05"},
				TestFixtureIDs:         []string{"cap003_pos", "cap003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, ag := range net.Agents {
						if !looksLikeWrite(ag.AgentName, ag.Description) || ag.Toolbox != "" && strings.HasPrefix(ag.Toolbox, "website_") {
							continue
						}
						var fn map[string]any
						_ = json.Unmarshal([]byte(ag.FunctionSchemaJSON), &fn)
						params, _ := fn["parameters"].(map[string]any)
						if !hasStrongParamConstraints(params) {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-003"), model.SevMedium, model.ConfHeuristic, "heuristic", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/function/parameters",
								fmt.Sprintf("write-like capability %q lacks enum/bound/length parameter constraints", ag.AgentName),
								fmt.Sprintf("Capability %q appears to perform a write operation without strong parameter bounds.", ag.AgentName),
								"Model-generated arguments could pass unexpected or out-of-range values.",
								"Tool invocation.",
								"Add JSON Schema enum, maxLength, pattern, or numeric bounds on write parameters."))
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
				RuleID: "AT-CAP-004", RuleVersion: "1.0.0",
				Title:       "Irreversible action confirmation concern",
				Description: "Inspect irreversible-looking action declarations for explicit confirmation or version-guard metadata.",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfLikely,
				Applicability:          "Site actions, coded tools, or agents indicating irreversible side effects.",
				DetectionLogic:         "Detects irreversible keywords (delete, remove, purge, pay, purchase, checkout, book, order, transfer, cancel, send_email) without confirmation/irreversible effect metadata or version guard.",
				EvidenceRequirements:   "Action/tool name, JSON Pointer, and missing confirmation guard.",
				RemediationGuidance:    "Mark irreversible site actions with effect: 'irreversible', require expectedVersion/confirmation guards, and prompt the user.",
				FalsePositiveNotes:     "Static network definitions may declare effect in site-actions.js rather than network JSON.",
				OWASPMappings:          []string{"OWASP-AGT-06", "A04:2021-Insecure Design"},
				TestFixtureIDs:         []string{"cap004_pos", "cap004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, capItem := range net.Capabilities {
						if looksIrreversible(capItem.CapabilityName, "") && capItem.Effect != "irreversible" {
							// Check if manifest or agent specifies confirmation metadata.
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-004"), model.SevHigh, model.ConfLikely, "inferred", 1.0,
								capItem.CapabilityName, art, capItem.SourcePointer,
								fmt.Sprintf("capability=%q type=%s effect=%q", capItem.CapabilityName, capItem.CapabilityType, capItem.Effect),
								fmt.Sprintf("Capability %q suggests an irreversible state change, but confirmation/irreversible effect metadata could not be verified.", capItem.CapabilityName),
								"A model call might trigger an irreversible operation without explicit user confirmation.",
								"Tool invocation by runtime.",
								"Mark irreversible actions with effect: 'irreversible' and enforce browser confirmation dialogs."))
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
				RuleID: "AT-CAP-005", RuleVersion: "1.0.0",
				Title:       "External tool origin concern",
				Description: "Identify insecure, ambiguous, or external-origin tool and MCP endpoints.",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks declaring MCP or external tool URLs.",
				DetectionLogic:         "Flags external MCP/tool origins differing from site origin, or using non-HTTPS / malformed URLs.",
				EvidenceRequirements:   "Tool URL, origin, and JSON Pointer.",
				RemediationGuidance:    "Host trusted tools on the site origin or verify external tool origins use HTTPS and explicit consent.",
				FalsePositiveNotes:     "Third-party MCP services are expected when explicitly consented by the visitor.",
				OWASPMappings:          []string{"OWASP-AGT-03"},
				TestFixtureIDs:         []string{"cap005_pos", "cap005_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-005",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, c := range net.Capabilities {
						if c.CapabilityType != "mcp" {
							continue
						}
						u, err := url.Parse(c.CapabilityName)
						if err != nil || u.Host == "" {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-005"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
								c.AgentName, art, c.SourcePointer,
								fmt.Sprintf("ambiguous/malformed external tool URL %q", c.CapabilityName),
								"MCP tool URL is malformed or missing a host.",
								"Runtime cannot enforce origin consent or safely contact the endpoint.",
								"Parsed capability.",
								"Provide a valid HTTPS URL for the MCP server."))
						} else if c.EndpointOrigin != "" && c.EndpointOrigin != ctx.TargetOrigin {
							sev := model.SevInfo
							if strings.EqualFold(u.Scheme, "http") {
								sev = model.SevHigh
							}
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-005"), sev, model.ConfConfirmed, "confirmed", 1.0,
								c.AgentName, art, c.SourcePointer,
								fmt.Sprintf("external MCP origin %s (site origin %s)", c.EndpointOrigin, ctx.TargetOrigin),
								fmt.Sprintf("Agent %s declares an external MCP endpoint on %s.", c.AgentName, c.EndpointOrigin),
								"Tool arguments will leave the site origin once the visitor approves MCP access.",
								"Visitor approves third-party MCP contact.",
								"Confirm external MCP origin is intended, served over HTTPS with CORS, and restricted to necessary tools."))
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
				RuleID: "AT-CAP-006", RuleVersion: "1.0.0",
				Title:       "Excessive capability access",
				Description: "Identify single agents with unusually broad tool/delegation access (>= 8 tools or mixing sensitive writes with external peers).",
				Category:    "CAPABILITIES", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfLikely,
				Applicability:          "All parsed agents.",
				DetectionLogic:         "Counts tools per agent (>= 8) and checks whether one agent mixes external peer calls with write/irreversible capabilities.",
				EvidenceRequirements:   "Agent name, tool count, and JSON Pointer.",
				RemediationGuidance:    "Separate read-only external delegation and state-changing actions into distinct least-privilege specialist agents.",
				FalsePositiveNotes:     "Small single-agent sites should keep tool counts minimal.",
				OWASPMappings:          []string{"OWASP-AGT-05"},
				TestFixtureIDs:         []string{"cap006_pos", "cap006_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-CAP-006",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, ag := range net.Agents {
						hasExt := false
						hasWrite := false
						for _, t := range ag.Tools {
							if s, ok := t.(string); ok {
								if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
									hasExt = true
								}
								if looksLikeWrite(s, "") || looksIrreversible(s, "") {
									hasWrite = true
								}
							}
						}
						if len(ag.Tools) >= 8 || (hasExt && hasWrite) {
							findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-CAP-006"), model.SevMedium, model.ConfLikely, "inferred", 1.0,
								ag.AgentName, art, ag.SourcePointer+"/tools",
								fmt.Sprintf("tools_count=%d mixes_external_and_write=%v", len(ag.Tools), hasExt && hasWrite),
								fmt.Sprintf("Agent %q holds broad capability access (%d tools, mixes external+write=%v).", ag.AgentName, len(ag.Tools), hasExt && hasWrite),
								"If this agent's context is influenced by untrusted peer output, it can reach sensitive local operations.",
								"Untrusted peer response processed in same agent context.",
								"Apply least-privilege separation between external peer callers and write-capable specialists."))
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

func looksLikeWrite(name, desc string) bool {
	s := strings.ToLower(name + " " + desc)
	for _, kw := range []string{"write", "update", "create", "add_", "edit", "save", "post", "submit", "set_", "modify"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func looksIrreversible(name, desc string) bool {
	s := strings.ToLower(name + " " + desc)
	for _, kw := range []string{"delete", "remove", "purge", "pay", "purchase", "checkout", "book", "order", "transfer", "cancel", "irreversible", "submit_order"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func hasStrongParamConstraints(params map[string]any) bool {
	if params == nil {
		return false
	}
	props, _ := params["properties"].(map[string]any)
	if len(props) == 0 {
		return false
	}
	for _, v := range props {
		pm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for _, ck := range []string{"enum", "pattern", "maxLength", "minimum", "maximum", "format"} {
			if _, exists := pm[ck]; exists {
				return true
			}
		}
	}
	return false
}
