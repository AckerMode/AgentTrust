package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
)

func TestStore_LifecycleAndCascadeDelete(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	if err := st.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	run := model.ScanRun{
		ID: "scn_1", TargetURL: "https://site.example/net", TargetOrigin: "https://site.example",
		NetworkName: "net", ProfileVersion: "0.3", ScannerVersion: "0.3.0",
		Mode: "passive", Status: model.StatusQueued, CreatedAt: now,
	}
	if err := st.CreateScan(ctx, run); err != nil {
		t.Fatal(err)
	}
	_ = st.AppendScanEvent(ctx, model.ScanEvent{ID: "ev1", ScanID: "scn_1", Seq: 1, EventType: "scan_stage", Stage: "QUEUED", CreatedAt: now})
	evs, err := st.ListScanEvents(ctx, "scn_1", 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("expected 1 scan event, got %d err=%v", len(evs), err)
	}

	run.Status = model.StatusCompleted
	run.RiskIndex = 12
	run.Summary = &model.ScanSummary{RiskIndex: 12, ConformanceStatus: model.ConfConformant}
	if err := st.SaveScanResults(ctx, run,
		[]model.Artifact{{ID: "art1", ScanID: "scn_1", ArtifactType: "manifest", SourceURL: "https://site.example/agent-manifest.json", HTTPStatus: 200, RetrievedAt: now}},
		[]model.AgentNetwork{{Name: "net", FrontAgent: "front", Agents: []model.Agent{{ID: "ag1", ScanID: "scn_1", NetworkName: "net", AgentName: "front", IsFrontAgent: true}}}},
		model.NormalizedGraph{Edges: []model.GraphEdge{{ID: "e1", ScanID: "scn_1", SourceNode: "agent:net:front", DestinationNode: "action:read", EdgeType: "site_action", ResolvedStatus: "verified"}}},
		[]model.Finding{{ID: "f1", ScanID: "scn_1", RuleID: "AT-PROV-001", RuleVersion: "1.0.0", Category: "PROVENANCE", Title: "Info", Severity: model.SevInfo, Confidence: model.ConfConfirmed, Status: "OPEN", DedupKey: "k1"}},
		[]model.RuleResult{{ID: "rr1", ScanID: "scn_1", RuleID: "AT-PROV-001", RuleVersion: "1.0.0", Outcome: model.OutcomeFinding}},
	); err != nil {
		t.Fatal(err)
	}

	got, err := st.GetScan(ctx, "scn_1")
	if err != nil || got == nil || got.RiskIndex != 12 {
		t.Fatalf("unexpected GetScan result: %+v err=%v", got, err)
	}

	list, err := st.ListScans(ctx, ScanFilter{Origin: "site.example"})
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 filtered scan, got %d err=%v", len(list), err)
	}

	ok, err := st.DeleteScan(ctx, "scn_1")
	if err != nil || !ok {
		t.Fatalf("delete failed: ok=%v err=%v", ok, err)
	}
	if gone, _ := st.GetScan(ctx, "scn_1"); gone != nil {
		t.Fatal("expected scan to be deleted")
	}
	if arts, _ := st.ListArtifacts(ctx, "scn_1"); len(arts) != 0 {
		t.Fatal("expected cascade delete on artifacts")
	}
}

func BenchmarkSaveScanResults(b *testing.B) {
	st, err := Open(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	now := time.Now().UTC()
	run := model.ScanRun{
		ID: "scn_bench", TargetURL: "https://bench.example/net", TargetOrigin: "https://bench.example",
		NetworkName: "net", ProfileVersion: "0.3", ScannerVersion: "0.3.0",
		Mode: "passive", Status: model.StatusCompleted, CreatedAt: now,
		Summary: &model.ScanSummary{TrustScore: 85, ConformanceStatus: model.ConfConformant},
	}
	if err := st.CreateScan(ctx, run); err != nil {
		b.Fatal(err)
	}

	var agents []model.Agent
	var caps []model.Capability
	var edges []model.GraphEdge
	var findings []model.Finding
	var rrs []model.RuleResult
	for i := 0; i < 20; i++ {
		agents = append(agents, model.Agent{
			ID: fmt.Sprintf("ag_%d", i), ScanID: run.ID, NetworkName: "net", AgentName: fmt.Sprintf("agent_%d", i),
			NodeType: "helper_agent", Description: "bench",
		})
		caps = append(caps, model.Capability{
			ID: fmt.Sprintf("cap_%d", i), ScanID: run.ID, AgentName: fmt.Sprintf("agent_%d", i),
			CapabilityName: fmt.Sprintf("tool_%d", i), CapabilityType: "local_tool",
		})
		edges = append(edges, model.GraphEdge{
			ID: fmt.Sprintf("edge_%d", i), ScanID: run.ID, SourceNode: "agent:net:agent_0",
			DestinationNode: fmt.Sprintf("agent:net:agent_%d", i), EdgeType: "internal_delegation", ResolvedStatus: "verified",
		})
		findings = append(findings, model.Finding{
			ID: fmt.Sprintf("f_%d", i), ScanID: run.ID, RuleID: "AT-CAP-002", RuleVersion: "1.0.0",
			Category: "CAPABILITIES", Title: "Bench", Severity: model.SevMedium, Confidence: model.ConfLikely,
			Status: "OPEN", DedupKey: fmt.Sprintf("dk_%d", i),
		})
	}
	for i := 0; i < 42; i++ {
		rrs = append(rrs, model.RuleResult{
			ID: fmt.Sprintf("rr_%d", i), ScanID: run.ID, RuleID: fmt.Sprintf("AT-R-%03d", i),
			RuleVersion: "1.0.0", Outcome: model.OutcomePass,
		})
	}
	arts := []model.Artifact{{
		ID: "art_1", ScanID: run.ID, ArtifactType: "manifest", SourceURL: "https://bench.example/agent-manifest.json",
		HTTPStatus: 200, RetrievedAt: now,
	}}
	nets := []model.AgentNetwork{{Name: "net", FrontAgent: "agent_0", Agents: agents, Capabilities: caps}}
	gr := model.NormalizedGraph{Edges: edges}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := st.SaveScanResults(ctx, run, arts, nets, gr, findings, rrs); err != nil {
			b.Fatal(err)
		}
	}
}
