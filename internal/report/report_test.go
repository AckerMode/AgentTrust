package report

import (
	"strings"
	"testing"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
)

func TestBuildAndRender_EscapesHTMLAndIncludesAllSections(t *testing.T) {
	run := model.ScanRun{
		ID: "scn1", TargetURL: "https://site.example/net", ScannerVersion: "0.3.0",
		ProfileVersion: "0.3", Status: model.StatusCompleted,
		TrustScore: 85, TrustClassification: "Generally trusted",
		RiskIndex: 15, RiskFormulaVersion: "v2.0.0", RiskBand: "Guarded", ConformanceStatus: model.ConfConformant,
		CreatedAt: time.Now().UTC(),
		Summary: &model.ScanSummary{
			ExternalPeerOrigins: []string{"https://peer.example"},
			CategoryScores: []model.CategoryScore{
				{Key: "identity_provenance", Label: "Identity & provenance", Weight: 15, Score: 15, Penalty: 0},
			},
		},
	}
	caps := []model.Capability{
		{ID: "c1", AgentName: "front", CapabilityName: "lookup_rule", CapabilityType: "site_action", Effect: "read", EndpointOrigin: "https://site.example"},
	}
	sims := []map[string]any{
		{"id": "sim1", "policy_profile_id": "pol_default", "decision": "REQUIRE_APPROVAL", "created_at": "2026-12-13T00:00:00Z"},
	}
	findings := []model.Finding{{
		ID: "f1", RuleID: "AT-INST-001", Severity: model.SevMedium, Confidence: model.ConfHeuristic,
		AffectedResource: "agent<script>alert(1)</script>", JSONPointer: "/tools/0",
		EvidenceRedacted: "ignore", Explanation: "Heuristic match", PotentialImpact: "Context shift", Recommendation: "Review",
	}}
	rep := Build(run, nil, nil, nil, caps, findings, sims)
	j, err := RenderJSON(rep)
	if err != nil || !strings.Contains(string(j), `"scan_limitations"`) {
		t.Fatalf("JSON render missing expected structure: err=%v", err)
	}
	md := RenderMarkdown(rep)
	if strings.Contains(md, "<script>") || !strings.Contains(md, "&lt;script&gt;") {
		t.Fatalf("expected HTML script tag to be escaped in Markdown output: %s", md)
	}
	htmlOut, err := RenderHTML(rep)
	if err != nil {
		t.Fatalf("HTML render failed: %v", err)
	}
	if strings.Contains(htmlOut, "<script>alert(1)</script>") || !strings.Contains(htmlOut, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("expected HTML report to escape script tags")
	}
	for _, want := range []string{
		"Trust Score",
		"Peer Origin Inventory",
		"https://peer.example",
		"MCP &amp; Site Action Inventory",
		"lookup_rule",
		"Findings Grouped by Severity",
		"MEDIUM (1)",
		"Policy Simulations",
		"REQUIRE_APPROVAL",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Fatalf("expected HTML report to include %q", want)
		}
	}
}
