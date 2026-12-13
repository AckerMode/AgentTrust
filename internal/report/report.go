package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"strings"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
)

// FullReport encapsulates all 20 required report sections from PRD Section 12.2 & hackathon Trust Score.
type FullReport struct {
	ReportMetadata         map[string]any             `json:"report_metadata"`
	ScanTarget             string                     `json:"scan_target"`
	ScanTimestamp          string                     `json:"scan_timestamp"`
	ScannerVersion         string                     `json:"scanner_version"`
	SelectedProfile        string                     `json:"selected_profile"`
	TrustScore             int                        `json:"trust_score"`
	TrustClassification    string                     `json:"trust_classification"`
	InsufficientEvidence   bool                       `json:"insufficient_evidence"`
	CategoryScores         []model.CategoryScore      `json:"category_scores,omitempty"`
	RiskIndex              int                        `json:"risk_index"`
	RiskFormulaVersion     string                     `json:"risk_formula_version"`
	RiskBand               string                     `json:"risk_band"`
	CoveragePercent        float64                    `json:"coverage_percent"`
	ConformanceStatus      model.ConformanceStatus    `json:"conformance_status"`
	AgentInventory         []model.Agent              `json:"agent_inventory"`
	CapabilityInventory    []model.Capability         `json:"capability_inventory"`
	PeerOriginInventory    []string                   `json:"peer_origin_inventory"`
	MCPAndActionInventory  []model.Capability         `json:"mcp_and_action_inventory"`
	GraphSummary           map[string]any             `json:"graph_summary"`
	FindingsBySeverity     map[string][]model.Finding `json:"findings_by_severity"`
	Findings               []model.Finding            `json:"findings"`
	ArtifactHashes         []model.Artifact           `json:"artifact_hashes"`
	PolicySimulations      []map[string]any           `json:"policy_simulations"`
	ScanLimitations        []string                   `json:"scan_limitations"`
	UnassessedCapabilities []string                   `json:"unassessed_capabilities"`
}

// Build constructs the structured FullReport from persisted scan data.
func Build(
	run model.ScanRun,
	artifacts []model.Artifact,
	agents []model.Agent,
	edges []model.GraphEdge,
	caps []model.Capability,
	findings []model.Finding,
	sims []map[string]any,
) FullReport {
	var mcpAndActions []model.Capability
	for _, c := range caps {
		if c.CapabilityType == "mcp" || c.CapabilityType == "site_action" {
			mcpAndActions = append(mcpAndActions, c)
		}
	}
	bySev := map[string][]model.Finding{
		"CRITICAL": {}, "HIGH": {}, "MEDIUM": {}, "LOW": {}, "INFO": {},
	}
	for _, f := range findings {
		bySev[string(f.Severity)] = append(bySev[string(f.Severity)], f)
	}

	var peerOrigins, limitations, unassessed []string
	var catScores []model.CategoryScore
	if run.Summary != nil {
		peerOrigins = run.Summary.ExternalPeerOrigins
		limitations = run.Summary.Limitations
		unassessed = run.Summary.UnassessedCapabilities
		catScores = run.Summary.CategoryScores
	}
	limitations = append(limitations,
		"Static scanning cannot prove an agent is safe or verify remote runtime enforcement.",
		"Heuristic instruction findings require human review and do not establish malicious intent.",
	)

	ts := run.CreatedAt.UTC().Format(time.RFC3339)
	if run.CompletedAt != nil {
		ts = run.CompletedAt.UTC().Format(time.RFC3339)
	}

	return FullReport{
		ReportMetadata: map[string]any{
			"scan_id":          run.ID,
			"status":           run.Status,
			"mode":             run.Mode,
			"critical_present": run.CriticalPresent,
			"generated_at":     time.Now().UTC().Format(time.RFC3339),
		},
		ScanTarget:            run.TargetURL,
		ScanTimestamp:         ts,
		ScannerVersion:        run.ScannerVersion,
		SelectedProfile:       "Open Agentic Web MVP Profile " + run.ProfileVersion,
		TrustScore:            run.TrustScore,
		TrustClassification:   run.TrustClassification,
		InsufficientEvidence:  run.InsufficientEvidence,
		CategoryScores:        catScores,
		RiskIndex:             run.RiskIndex,
		RiskFormulaVersion:    run.RiskFormulaVersion,
		RiskBand:              run.RiskBand,
		CoveragePercent:       run.CoveragePercent,
		ConformanceStatus:     run.ConformanceStatus,
		AgentInventory:        agents,
		CapabilityInventory:   caps,
		PeerOriginInventory:   peerOrigins,
		MCPAndActionInventory: mcpAndActions,
		GraphSummary: map[string]any{
			"agent_count":      len(agents),
			"edge_count":       len(edges),
			"external_origins": peerOrigins,
		},
		FindingsBySeverity:     bySev,
		Findings:               findings,
		ArtifactHashes:         artifacts,
		PolicySimulations:      sims,
		ScanLimitations:        limitations,
		UnassessedCapabilities: unassessed,
	}
}

func RenderJSON(rep FullReport) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}

// RenderMarkdown formats a safe, escaped Markdown report using non-inflammatory PRD Section 12.3 phrasing.
func RenderMarkdown(rep FullReport) string {
	var b strings.Builder
	esc := func(s string) string {
		s = strings.ReplaceAll(s, "\r", "")
		return html.EscapeString(s)
	}

	fmt.Fprintf(&b, "# AgentTrust Security & Interoperability Report\n\n")
	fmt.Fprintf(&b, "- **Target:** `%s`\n", esc(rep.ScanTarget))
	fmt.Fprintf(&b, "- **Scan Timestamp:** %s\n", esc(rep.ScanTimestamp))
	fmt.Fprintf(&b, "- **Scanner Version:** %s\n", esc(rep.ScannerVersion))
	fmt.Fprintf(&b, "- **Profile:** %s\n", esc(rep.SelectedProfile))
	fmt.Fprintf(&b, "- **Trust Score:** %d / 100 (%s, formula `%s`)\n", rep.TrustScore, esc(rep.TrustClassification), esc(rep.RiskFormulaVersion))
	fmt.Fprintf(&b, "- **Risk Index (Inverted):** %d / 100 (%s)\n", rep.RiskIndex, esc(rep.RiskBand))
	fmt.Fprintf(&b, "- **Coverage:** %.2f%%\n", rep.CoveragePercent)
	fmt.Fprintf(&b, "- **Conformance Status:** `%s`\n\n", rep.ConformanceStatus)

	fmt.Fprintf(&b, "> Static risk indicators summarize observed published configuration; they do not prove trustworthiness or runtime safety.\n\n")

	fmt.Fprintf(&b, "## Agent Inventory (%d)\n\n", len(rep.AgentInventory))
	for _, ag := range rep.AgentInventory {
		fmt.Fprintf(&b, "- **%s** (`%s`, front_agent=%v): %s\n", esc(ag.AgentName), esc(ag.NodeType), ag.IsFrontAgent, esc(ag.Description))
	}

	fmt.Fprintf(&b, "\n## Peer Origins (%d)\n\n", len(rep.PeerOriginInventory))
	if len(rep.PeerOriginInventory) == 0 {
		fmt.Fprintf(&b, "- None declared.\n")
	} else {
		for _, o := range rep.PeerOriginInventory {
			fmt.Fprintf(&b, "- `%s`\n", esc(o))
		}
	}

	fmt.Fprintf(&b, "\n## Findings (%d)\n\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "### [%s] %s — %s (`%s`)\n\n", f.Severity, esc(f.RuleID), esc(f.Title), f.Confidence)
		fmt.Fprintf(&b, "- **Affected Resource:** `%s`\n", esc(f.AffectedResource))
		fmt.Fprintf(&b, "- **JSON Pointer:** `%s`\n", esc(f.JSONPointer))
		fmt.Fprintf(&b, "- **Artifact Hash:** `%s`\n", esc(f.ArtifactHash))
		fmt.Fprintf(&b, "- **Evidence (Redacted):** `%s`\n", esc(f.EvidenceRedacted))
		fmt.Fprintf(&b, "- **Explanation:** %s\n", esc(f.Explanation))
		fmt.Fprintf(&b, "- **Potential Impact:** %s\n", esc(f.PotentialImpact))
		fmt.Fprintf(&b, "- **Remediation:** %s\n\n", esc(f.Recommendation))
	}

	fmt.Fprintf(&b, "## Artifact Hashes\n\n")
	for _, a := range rep.ArtifactHashes {
		fmt.Fprintf(&b, "- `%s` (%s, HTTP %d, CORS `%s`): SHA-256 `%s`\n", esc(a.SourceURL), esc(a.ArtifactType), a.HTTPStatus, esc(a.CORSStatus), esc(a.ContentSHA256))
	}

	fmt.Fprintf(&b, "\n## Scan Limitations & Unassessed Capabilities\n\n")
	for _, l := range rep.ScanLimitations {
		fmt.Fprintf(&b, "- %s\n", esc(l))
	}
	for _, u := range rep.UnassessedCapabilities {
		fmt.Fprintf(&b, "- Unassessed: %s\n", esc(u))
	}

	return b.String()
}

var htmlReportTmpl = template.Must(template.New("agenttrust_report").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AgentTrust Security Report — {{.ScanTarget}}</title>
<style>
  :root {
    --primary: #0057d2;
    --primary-deep: #0040b0;
    --canvas: #ffffff;
    --chrome: #f5f6f7;
    --band: #eaecee;
    --band-blue: #ebf8ff;
    --ink: #000000;
    --ink-body: #223548;
    --ink-meta: #475e75;
    --hairline: #475e75;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; color: var(--ink-body); background: var(--canvas); line-height: 1.5; }
  .bar { background: var(--chrome); border-bottom: 1px solid var(--band); padding: 16px 32px; }
  .hero { background: var(--primary-deep); color: #ffffff; padding: 28px 32px; }
  .hero h1 { margin: 0 0 8px 0; font-size: 28px; font-weight: 600; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 32px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin: 16px 0; }
  .card { background: var(--chrome); border: 1px solid var(--band); border-radius: 8px; padding: 14px 16px; }
  .label { font-size: 12px; color: var(--ink-meta); text-transform: uppercase; }
  .val { font-size: 22px; font-weight: 700; color: var(--ink); margin-top: 4px; }
  h2 { color: var(--ink); font-size: 20px; margin: 28px 0 12px; border-bottom: 2px solid var(--band); padding-bottom: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--band); vertical-align: top; }
  th { color: var(--ink-meta); font-weight: 600; background: var(--chrome); }
  code { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 12px; background: var(--band); padding: 2px 5px; border-radius: 4px; }
  .finding { border: 1px solid var(--band); border-left: 4px solid var(--primary); border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; background: var(--canvas); }
  .sev { display: inline-block; font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 4px; background: var(--band-blue); color: var(--primary-deep); }
  .notice { background: var(--band-blue); padding: 12px 16px; border-radius: 8px; font-size: 13px; margin: 16px 0; }
  footer { background: var(--band); color: var(--ink-meta); padding: 16px 32px; font-size: 13px; margin-top: 40px; }
</style>
</head>
<body>
  <div class="bar"><strong>AgentTrust</strong> · Open Agentic Web Security &amp; Interoperability Audit Report</div>
  <div class="hero">
    <h1>{{.ScanTarget}}</h1>
    <div>Scanned: {{.ScanTimestamp}} · {{.SelectedProfile}} · Scanner v{{.ScannerVersion}}</div>
  </div>
  <div class="wrap">
    <div class="grid">
      <div class="card"><div class="label">Trust Score</div><div class="val">{{.TrustScore}} / 100</div><div>{{.TrustClassification}}</div></div>
      <div class="card"><div class="label">Conformance</div><div class="val">{{.ConformanceStatus}}</div><div>Formula {{.RiskFormulaVersion}}</div></div>
      <div class="card"><div class="label">Coverage</div><div class="val">{{printf "%.1f" .CoveragePercent}}%</div><div>Risk Index: {{.RiskIndex}}/100</div></div>
      <div class="card"><div class="label">Findings</div><div class="val">{{len .Findings}}</div><div>Agents: {{len .AgentInventory}} · Peers: {{len .PeerOriginInventory}}</div></div>
    </div>

    <div class="notice">
      Observable static configuration assessment only — never a guarantee of runtime safety or malicious intent. Redacted evidence is shown below.
    </div>

    {{if .CategoryScores}}
    <h2>Trust Score Category Breakdown</h2>
    <table>
      <thead><tr><th>Category</th><th>Score</th><th>Weight</th><th>Penalty</th></tr></thead>
      <tbody>
        {{range .CategoryScores}}
        <tr><td>{{.Label}}</td><td><strong>{{.Score}}</strong> / {{.Weight}}</td><td>{{.Weight}}</td><td>-{{.Penalty}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{end}}

    <h2>Agent Inventory ({{len .AgentInventory}})</h2>
    {{if .AgentInventory}}
    <table>
      <thead><tr><th>Agent</th><th>Network</th><th>Role</th><th>Description</th></tr></thead>
      <tbody>
        {{range .AgentInventory}}
        <tr><td><code>{{.AgentName}}</code></td><td>{{.NetworkName}}</td><td>{{if .IsFrontAgent}}Front Agent{{else}}{{.NodeType}}{{end}}</td><td>{{.Description}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p>No agents parsed.</p>{{end}}

    <h2>Capability Inventory ({{len .CapabilityInventory}})</h2>
    {{if .CapabilityInventory}}
    <table>
      <thead><tr><th>Agent</th><th>Capability</th><th>Type</th><th>Effect</th><th>Origin</th></tr></thead>
      <tbody>
        {{range .CapabilityInventory}}
        <tr><td><code>{{.AgentName}}</code></td><td><code>{{.CapabilityName}}</code></td><td>{{.CapabilityType}}</td><td>{{.Effect}}</td><td>{{.EndpointOrigin}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p>No capabilities declared.</p>{{end}}

    <h2>Peer Origin Inventory ({{len .PeerOriginInventory}})</h2>
    {{if .PeerOriginInventory}}
    <ul>
      {{range .PeerOriginInventory}}<li><code>{{.}}</code></li>{{end}}
    </ul>
    {{else}}<p>No external peer origins declared.</p>{{end}}

    <h2>MCP &amp; Site Action Inventory ({{len .MCPAndActionInventory}})</h2>
    {{if .MCPAndActionInventory}}
    <table>
      <thead><tr><th>Agent</th><th>Name</th><th>Type</th><th>Effect</th><th>Origin</th></tr></thead>
      <tbody>
        {{range .MCPAndActionInventory}}
        <tr><td><code>{{.AgentName}}</code></td><td><code>{{.CapabilityName}}</code></td><td>{{.CapabilityType}}</td><td>{{.Effect}}</td><td>{{.EndpointOrigin}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p>No MCP endpoints or site actions declared.</p>{{end}}

    <h2>Findings Grouped by Severity ({{len .Findings}})</h2>
    {{if .Findings}}
      {{range .SeverityGroups}}
        {{if .Items}}
        <h3>{{.Severity}} ({{len .Items}})</h3>
        {{range .Items}}
        <div class="finding">
          <div><span class="sev">{{.Severity}}</span> <code>{{.RuleID}}</code> <strong>{{.Title}}</strong> · Confidence: {{.Confidence}} ({{.AssessmentKind}})</div>
          <p><strong>Affected:</strong> <code>{{.AffectedResource}}</code> · <strong>Pointer:</strong> <code>{{.JSONPointer}}</code></p>
          <p><strong>Evidence (Redacted):</strong> <code>{{.EvidenceRedacted}}</code></p>
          <p>{{.Explanation}}</p>
          <p><strong>Impact:</strong> {{.PotentialImpact}}<br /><strong>Remediation:</strong> {{.Recommendation}}</p>
        </div>
        {{end}}
        {{end}}
      {{end}}
    {{else}}<p>No findings recorded.</p>{{end}}

    <h2>Policy Simulations ({{len .PolicySimulations}})</h2>
    {{if .PolicySimulations}}
    <table>
      <thead><tr><th>Simulation</th><th>Profile</th><th>Decision</th><th>Timestamp</th></tr></thead>
      <tbody>
        {{range .PolicySimulations}}
        <tr><td><code>{{index . "id"}}</code></td><td><code>{{index . "policy_profile_id"}}</code></td><td><strong>{{index . "decision"}}</strong></td><td>{{index . "created_at"}}</td></tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p>No policy simulations attached to this scan.</p>{{end}}

    <h2>Artifact Digests ({{len .ArtifactHashes}})</h2>
    {{if .ArtifactHashes}}
    <table>
      <thead><tr><th>Type</th><th>URL</th><th>Status</th><th>CORS</th><th>SHA-256</th></tr></thead>
      <tbody>
        {{range .ArtifactHashes}}
        <tr><td>{{.ArtifactType}}</td><td><code>{{.SourceURL}}</code></td><td>{{.HTTPStatus}}</td><td>{{.CORSStatus}}</td><td><code>{{.ContentSHA256}}</code></td></tr>
        {{end}}
      </tbody>
    </table>
    {{else}}<p>No artifacts recorded.</p>{{end}}

    <h2>Scan Limitations &amp; Unassessed Capabilities</h2>
    <ul>
      {{range .ScanLimitations}}<li>{{.}}</li>{{end}}
      {{range .UnassessedCapabilities}}<li>Unassessed: {{.}}</li>{{end}}
    </ul>
  </div>
  <footer>Generated by AgentTrust v{{.ScannerVersion}} · Open Agentic Web MVP Profile</footer>
</body>
</html>`))

type htmlSeverityGroup struct {
	Severity string
	Items    []model.Finding
}

type htmlReportData struct {
	FullReport
	SeverityGroups []htmlSeverityGroup
}

// RenderHTML formats a context-escaped standalone HTML security audit report.
func RenderHTML(rep FullReport) (string, error) {
	order := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	groups := make([]htmlSeverityGroup, 0, len(order))
	for _, sev := range order {
		if items := rep.FindingsBySeverity[sev]; len(items) > 0 {
			groups = append(groups, htmlSeverityGroup{Severity: sev, Items: items})
		}
	}
	var buf bytes.Buffer
	if err := htmlReportTmpl.Execute(&buf, htmlReportData{FullReport: rep, SeverityGroups: groups}); err != nil {
		return "", err
	}
	return buf.String(), nil
}
