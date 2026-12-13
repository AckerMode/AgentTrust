package rules

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/agenttrust/agenttrust/internal/model"
)

func publicationRules() []Rule {
	return []Rule{
		{
			Meta: RuleMeta{
				RuleID: "AT-PUB-001", RuleVersion: "1.0.0",
				Title:       "Missing agent manifest",
				Description: "Detect when the expected public agent-manifest.json cannot be retrieved.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All Open Agentic Web site scans.",
				DetectionLogic:         "Checks whether agent-manifest.json returned HTTP 200.",
				EvidenceRequirements:   "Target manifest URL and HTTP status or fetch error.",
				RemediationGuidance:    "Publish a valid agent-manifest.json with HTTP 200 at the site base path.",
				FalsePositiveNotes:     "None when scanning a site base URL; confirm subpath if site hosts agents under a subpath.",
				OWASPMappings:          []string{"OWASP-AGT-01", "A05:2021-Security Misconfiguration"},
				TestFixtureIDs:         []string{"pub001_pos", "pub001_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-001",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.ManifestArtifact == nil || ctx.ManifestArtifact.HTTPStatus != 200 {
					status := 0
					if ctx.ManifestArtifact != nil {
						status = ctx.ManifestArtifact.HTTPStatus
					}
					f := makeFinding(ctx, ruleMetaByID("AT-PUB-001"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
						ctx.TargetOrigin, ctx.ManifestArtifact, "/",
						fmt.Sprintf("HTTP status=%d at %s/agent-manifest.json", status, ctx.TargetOrigin),
						"The site did not serve a readable agent-manifest.json with HTTP 200.",
						"Callers and peer sites cannot discover or validate published agent networks.",
						"Public GET access to agent-manifest.json.",
						"Publish agent-manifest.json at the site base path returning HTTP 200.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PUB-002", RuleVersion: "1.0.0",
				Title:       "Invalid manifest JSON",
				Description: "Detect malformed JSON in agent-manifest.json.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Scans where agent-manifest.json was retrieved.",
				DetectionLogic:         "Attempts strict JSON object parsing of agent-manifest.json.",
				EvidenceRequirements:   "Parse error location and artifact hash.",
				RemediationGuidance:    "Fix JSON syntax errors in agent-manifest.json so it parses as a valid JSON object.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub002_pos", "pub002_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-002",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.ManifestArtifact == nil || ctx.ManifestArtifact.HTTPStatus != 200 {
					return model.OutcomeNotApplicable, nil, "manifest not retrieved"
				}
				if ctx.ManifestParseErr != nil {
					f := makeFinding(ctx, ruleMetaByID("AT-PUB-002"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
						"agent-manifest.json", ctx.ManifestArtifact, "/",
						ctx.ManifestParseErr.Error(),
						"agent-manifest.json is not valid JSON.",
						"Any Open Agentic Web runtime fails to parse the manifest.",
						"Manifest retrieval succeeded.",
						"Validate agent-manifest.json with a strict JSON parser.")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				return model.OutcomePass, nil, ""
			},
		},
		{
			Meta: RuleMeta{
				RuleID: "AT-PUB-003", RuleVersion: "1.0.0",
				Title:       "Missing required network entry fields",
				Description: "Detect missing required name, front_man, or hocon fields in manifest network entries.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Valid parsed agent-manifest.json.",
				DetectionLogic:         "Checks each entry in manifest.networks for non-empty name, front_man, and hocon.",
				EvidenceRequirements:   "JSON Pointer to the incomplete network entry.",
				RemediationGuidance:    "Ensure every manifest.networks entry specifies name, front_man, and hocon.",
				FalsePositiveNotes:     "None; required by Open Agentic Web MVP Profile §3.3.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub003_pos", "pub003_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-003",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no parsed manifest"
				}
				if len(ctx.Manifest.Networks) == 0 {
					f := makeFinding(ctx, ruleMetaByID("AT-PUB-003"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
						"manifest.networks", ctx.ManifestArtifact, "/networks",
						"networks array is empty or missing",
						"Manifest lists zero published agent networks.",
						"No network can be resolved or executed.",
						"Parsed manifest.",
						"Add at least one entry with name, front_man, and hocon to networks[].")
					return model.OutcomeFinding, []model.Finding{f}, ""
				}
				var findings []model.Finding
				for i, n := range ctx.Manifest.Networks {
					var missing []string
					if strings.TrimSpace(n.Name) == "" {
						missing = append(missing, "name")
					}
					if strings.TrimSpace(n.FrontMan) == "" {
						missing = append(missing, "front_man")
					}
					if strings.TrimSpace(n.Hocon) == "" {
						missing = append(missing, "hocon")
					}
					if len(missing) > 0 {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-003"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							fmt.Sprintf("networks[%d]", i), ctx.ManifestArtifact, fmt.Sprintf("/networks/%d", i),
							"missing fields: "+strings.Join(missing, ", "),
							fmt.Sprintf("Manifest network entry %d is missing required fields: %s.", i, strings.Join(missing, ", ")),
							"Callers cannot reliably resolve the network entry point or definition.",
							"Parsed manifest.",
							"Populate name, front_man, and hocon on every entry in networks[]."))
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
				RuleID: "AT-PUB-004", RuleVersion: "1.0.0",
				Title:       "Duplicate network names",
				Description: "Detect ambiguous duplicate network names in one manifest.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Valid parsed manifest with network entries.",
				DetectionLogic:         "Counts occurrences of each network.name in manifest.networks.",
				EvidenceRequirements:   "Duplicated network name and JSON Pointers.",
				RemediationGuidance:    "Assign a unique name to every network entry in agent-manifest.json.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub004_pos", "pub004_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-004",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no parsed manifest"
				}
				seen := make(map[string]int)
				var findings []model.Finding
				for i, n := range ctx.Manifest.Networks {
					if n.Name == "" {
						continue
					}
					seen[n.Name]++
					if seen[n.Name] == 2 {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-004"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							n.Name, ctx.ManifestArtifact, fmt.Sprintf("/networks/%d/name", i),
							fmt.Sprintf("duplicate network name %q", n.Name),
							fmt.Sprintf("Network name %q appears multiple times in agent-manifest.json.", n.Name),
							"Callers enforcing exact network matching will reject ambiguous selection.",
							"Parsed manifest.",
							"Deduplicate network names in manifest.networks."))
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
				RuleID: "AT-PUB-005", RuleVersion: "1.0.0",
				Title:       "Missing front agent",
				Description: "Detect missing or unresolved front-agent references.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Parsed networks.",
				DetectionLogic:         "Verifies that front_man is declared and matches an agent in tools[].",
				EvidenceRequirements:   "Network name, declared front_man, and tools[] agent names.",
				RemediationGuidance:    "Ensure front_man matches a defined LLM agent inside the resolved network tools[] array.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub005_pos", "pub005_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-005",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no parsed networks"
				}
				var findings []model.Finding
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					found := false
					for _, ag := range net.Agents {
						if ag.AgentName == net.FrontAgent && net.FrontAgent != "" {
							found = true
							break
						}
					}
					if !found {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-005"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							net.Name, art, "/tools",
							fmt.Sprintf("front_man=%q not resolved among %d agents", net.FrontAgent, len(net.Agents)),
							fmt.Sprintf("Network %q does not have a valid resolvable front agent (%q).", net.Name, net.FrontAgent),
							"The browser runtime cannot enter or execute the agent network.",
							"Parsed network definition.",
							"Define the front agent in tools[] and set front_man in agent-manifest.json."))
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
				RuleID: "AT-PUB-006", RuleVersion: "1.0.0",
				Title:       "Missing network definition",
				Description: "Detect a missing or inaccessible referenced network artifact.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Manifest entries with hocon reference.",
				DetectionLogic:         "Checks HTTP status of fetched network definition artifact.",
				EvidenceRequirements:   "Network artifact URL and HTTP status.",
				RemediationGuidance:    "Publish the resolved .network.json artifact at the path specified by manifest.networks[].hocon.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub006_pos", "pub006_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-006",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil || len(ctx.Manifest.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no manifest networks"
				}
				var findings []model.Finding
				for i, entry := range ctx.Manifest.Networks {
					art, ok := ctx.NetworkArtifacts[entry.Name]
					if !ok || art.HTTPStatus != 200 {
						status := 0
						if art != nil {
							status = art.HTTPStatus
						}
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-006"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							entry.Name, art, fmt.Sprintf("/networks/%d/hocon", i),
							fmt.Sprintf("hocon=%q HTTP status=%d", entry.Hocon, status),
							fmt.Sprintf("Network definition for %q could not be retrieved (HTTP %d).", entry.Name, status),
							"The network cannot be loaded or validated.",
							"Manifest parsed.",
							"Ensure the network JSON artifact exists and returns HTTP 200."))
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
				RuleID: "AT-PUB-007", RuleVersion: "1.0.0",
				Title:       "Invalid network JSON",
				Description: "Detect malformed resolved network JSON.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Retrieved network artifacts.",
				DetectionLogic:         "Checks whether the retrieved network artifact parses cleanly as JSON.",
				EvidenceRequirements:   "Artifact URL and parse error.",
				RemediationGuidance:    "Generate the network JSON using the official build_network.mjs workflow.",
				FalsePositiveNotes:     "Raw HOCON files served directly without JSON serialization fail strict JSON browser loading.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub007_pos", "pub007_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-007",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.NetworkArtifacts) == 0 {
					return model.OutcomeNotApplicable, nil, "no network artifacts"
				}
				var findings []model.Finding
				for netName, art := range ctx.NetworkArtifacts {
					if art.HTTPStatus == 200 && art.NormalizedJSON == "" {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-007"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							netName, art, "/",
							"artifact body did not parse as valid JSON object",
							fmt.Sprintf("Network artifact for %q is malformed JSON or unresolved non-JSON syntax.", netName),
							"Browser runtimes requiring resolved JSON cannot load the network.",
							"Artifact returned HTTP 200.",
							"Serialize the resolved network to valid JSON via build_network.mjs."))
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
				RuleID: "AT-PUB-008", RuleVersion: "1.0.0",
				Title:       "Network schema violations",
				Description: "Validate network JSON against the pinned Neuro SAN Draft 2020-12 schema.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevHigh, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Valid JSON network artifacts.",
				DetectionLogic:         "Runs jsonschema/v6 validation against internal/network/schemas/agent_network.schema.json.",
				EvidenceRequirements:   "Schema violation JSON Pointer and constraint message.",
				RemediationGuidance:    "Correct schema violations reported at the indicated JSON Pointer.",
				FalsePositiveNotes:     "None; pinned Neuro SAN schema permits valid extension fields.",
				OWASPMappings:          []string{"OWASP-AGT-01", "A04:2021-Insecure Design"},
				TestFixtureIDs:         []string{"pub008_pos", "pub008_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-008",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.SchemaIssues) == 0 && len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks validated"
				}
				var findings []model.Finding
				for netName, issues := range ctx.SchemaIssues {
					art := ctx.NetworkArtifacts[netName]
					for _, iss := range issues {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-008"), model.SevHigh, model.ConfConfirmed, "confirmed", 1.0,
							netName, art, iss.Pointer,
							iss.Message,
							fmt.Sprintf("Network %q violates Neuro SAN schema at %s: %s", netName, iss.Pointer, iss.Message),
							"Invalid network structure may break runtime validation or bypass tool schema expectations.",
							"JSON parsed.",
							"Fix the invalid field to conform to Neuro SAN Draft 2020-12 schema."))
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
				RuleID: "AT-PUB-009", RuleVersion: "1.0.0",
				Title:       "Unresolved internal agent reference",
				Description: "Detect calls to agent or tool names that do not exist in the network or manifest.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Networks with extracted graph edges.",
				DetectionLogic:         "Inspects graph edges with edge_type == unresolved_reference.",
				EvidenceRequirements:   "Source agent, missing target name, and JSON Pointer.",
				RemediationGuidance:    "Define the missing agent/tool in tools[], register it in actions.agentTools, or bind it in links.json.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01"},
				TestFixtureIDs:         []string{"pub009_pos", "pub009_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-009",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if len(ctx.Networks) == 0 {
					return model.OutcomeNotApplicable, nil, "no networks"
				}
				var findings []model.Finding
				for _, e := range ctx.Graph.Edges {
					if e.EdgeType == "unresolved_reference" || e.ResolvedStatus == "unresolved" {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-009"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							e.SourceNode, nil, e.SourcePointer,
							fmt.Sprintf("unresolved reference %q from %s", e.Capability, e.SourceNode),
							fmt.Sprintf("Agent %s references %q which does not exist in tools[], links.json, or manifest actions.", e.SourceNode, e.Capability),
							"Delegation or tool invocation will fail at runtime.",
							"Graph extraction completed.",
							"Add the target agent/tool definition or fix the misspelled reference."))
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
				RuleID: "AT-PUB-010", RuleVersion: "1.0.0",
				Title:       "Invalid published artifact reference",
				Description: "Detect malformed or unsupported URLs and paths in manifest or network references.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "Manifest and network URL references.",
				DetectionLogic:         "Validates hocon, actions.module, actions.bridge, MCP URLs, and peer URLs.",
				EvidenceRequirements:   "Invalid reference string and JSON Pointer.",
				RemediationGuidance:    "Use valid relative paths or clean https:// URLs without embedded credentials or invalid schemes.",
				FalsePositiveNotes:     "None.",
				OWASPMappings:          []string{"OWASP-AGT-01", "A10:2021-SSRF"},
				TestFixtureIDs:         []string{"pub010_pos", "pub010_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-010",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				if ctx.Manifest == nil {
					return model.OutcomeNotApplicable, nil, "no manifest"
				}
				var findings []model.Finding
				checkRef := func(ref, res, ptr string, art *model.Artifact) {
					if ref == "" {
						return
					}
					u, err := url.Parse(ref)
					if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-010"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
							res, art, ptr,
							fmt.Sprintf("invalid artifact reference %q", ref),
							fmt.Sprintf("Reference %q uses an unsupported scheme, embedded credentials, or malformed URL syntax.", ref),
							"Runtimes will reject or misresolve the artifact reference.",
							"Manifest/network parsed.",
							"Replace with a valid relative path or clean HTTPS URL."))
					}
				}
				for i, n := range ctx.Manifest.Networks {
					checkRef(n.Hocon, n.Name, fmt.Sprintf("/networks/%d/hocon", i), ctx.ManifestArtifact)
				}
				if ctx.Manifest.Actions != nil {
					checkRef(ctx.Manifest.Actions.Module, "actions.module", "/actions/module", ctx.ManifestArtifact)
					checkRef(ctx.Manifest.Actions.Bridge, "actions.bridge", "/actions/bridge", ctx.ManifestArtifact)
				}
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					for _, p := range net.Peers {
						if strings.Contains(p.Reference, "://") || strings.Contains(p.Reference, ":") {
							checkRef(p.Reference, p.SourceAgent, p.SourcePointer, art)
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
				RuleID: "AT-PUB-011", RuleVersion: "1.0.0",
				Title:       "Missing cross-origin access headers",
				Description: "Report missing Access-Control-Allow-Origin headers on public artifacts (interoperability impact).",
				Category:    "INTEROPERABILITY", DefaultSeverity: model.SevLow, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All retrieved public Open Agentic Web artifacts.",
				DetectionLogic:         "Inspects Access-Control-Allow-Origin on manifest, network, and links responses.",
				EvidenceRequirements:   "Artifact URL and observed CORS headers.",
				RemediationGuidance:    "Serve agent-manifest.json, network JSON, and links.json with Access-Control-Allow-Origin: * (or permitted caller origins).",
				FalsePositiveNotes:     "CORS is a browser access-control mechanism, not an authorization or security-trust boundary.",
				OWASPMappings:          []string{"OWASP-AGT-INTEROP"},
				TestFixtureIDs:         []string{"pub011_pos", "pub011_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-011",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				var arts []*model.Artifact
				if ctx.ManifestArtifact != nil && ctx.ManifestArtifact.HTTPStatus == 200 {
					arts = append(arts, ctx.ManifestArtifact)
				}
				for _, a := range ctx.NetworkArtifacts {
					if a.HTTPStatus == 200 {
						arts = append(arts, a)
					}
				}
				if len(arts) == 0 {
					return model.OutcomeNotApplicable, nil, "no artifacts retrieved"
				}
				var findings []model.Finding
				for _, a := range arts {
					if a.CORSStatus == "missing" {
						findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-011"), model.SevLow, model.ConfConfirmed, "confirmed", 1.0,
							a.ArtifactType, a, "/",
							fmt.Sprintf("Access-Control-Allow-Origin header missing on %s", a.FinalURL),
							"The public artifact lacks Access-Control-Allow-Origin; cross-origin browsers will fail to fetch it (interoperability impact, not a security flaw).",
							"Other Open Agentic Web sites cannot load this network in a visitor's browser.",
							"Cross-origin browser fetch.",
							"Configure static/HTTP hosting to send Access-Control-Allow-Origin: * on public agentic artifacts."))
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
				RuleID: "AT-PUB-012", RuleVersion: "1.0.0",
				Title:       "Non-HTTPS production artifact",
				Description: "Flag insecure http:// URLs on non-loopback production artifacts or peer references.",
				Category:    "PUBLICATION", DefaultSeverity: model.SevMedium, DefaultConfidence: model.ConfConfirmed,
				Applicability:          "All non-loopback artifact, peer, and MCP URLs.",
				DetectionLogic:         "Flags http:// scheme when host is not localhost, 127.0.0.1, or ::1.",
				EvidenceRequirements:   "Insecure URL and JSON Pointer.",
				RemediationGuidance:    "Use HTTPS for all non-loopback production artifacts, MCP servers, and peer networks.",
				FalsePositiveNotes:     "Loopback http:// (localhost / 127.0.0.1 / [::1]) is allowed for local development.",
				OWASPMappings:          []string{"OWASP-AGT-02", "A02:2021-Cryptographic Failures"},
				TestFixtureIDs:         []string{"pub012_pos", "pub012_neg"},
				DocumentationReference: "docs/rule-catalogue.md#AT-PUB-012",
			},
			Eval: func(ctx *EvalContext) (model.RuleOutcome, []model.Finding, string) {
				var findings []model.Finding
				checkHTTP := func(rawURL, res, ptr string, art *model.Artifact) {
					u, err := url.Parse(rawURL)
					if err != nil || !strings.EqualFold(u.Scheme, "http") {
						return
					}
					h := strings.ToLower(u.Hostname())
					if h == "localhost" || h == "127.0.0.1" || h == "::1" {
						return
					}
					findings = append(findings, makeFinding(ctx, ruleMetaByID("AT-PUB-012"), model.SevMedium, model.ConfConfirmed, "confirmed", 1.0,
						res, art, ptr,
						fmt.Sprintf("non-HTTPS non-loopback URL: %s", rawURL),
						fmt.Sprintf("Production resource %q uses unencrypted HTTP.", rawURL),
						"Network definitions, instructions, or responses can be tampered with in transit.",
						"Network path between caller and host.",
						"Migrate the endpoint and all published URLs to HTTPS."))
				}
				if ctx.ManifestArtifact != nil {
					checkHTTP(ctx.ManifestArtifact.FinalURL, "manifest", "/", ctx.ManifestArtifact)
				}
				for _, net := range ctx.Networks {
					art := ctx.NetworkArtifacts[net.Name]
					checkHTTP(net.SourceURL, net.Name, "/", art)
					for _, c := range net.Capabilities {
						if c.CapabilityType == "mcp" || c.CapabilityType == "external_network" {
							checkHTTP(c.CapabilityName, c.AgentName, c.SourcePointer, art)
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
