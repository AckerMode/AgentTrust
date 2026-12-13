package graph

import (
	"testing"

	"github.com/agenttrust/agenttrust/internal/manifest"
	"github.com/agenttrust/agenttrust/internal/model"
)

func TestBuild_CyclesDepthAndLimits(t *testing.T) {
	nets := []model.AgentNetwork{{
		Name: "cyc", FrontAgent: "a", SourceURL: "https://ex.example/cyc.network.json",
		ActionTools: []string{"ping"},
		Agents: []model.Agent{
			{AgentName: "a", IsFrontAgent: true, NodeType: "front_agent", SourcePointer: "/tools/0", Tools: []any{"b", "website_ping", "missing_node"}},
			{AgentName: "b", NodeType: "helper_agent", SourcePointer: "/tools/1", Tools: []any{"a", "https://peer.example/other"}},
		},
	}}
	m := &manifest.Manifest{AllowedPeers: []string{"https://peer.example"}}

	res := Build("scn1", nets, m, "https://ex.example", 500, 2000)
	if len(res.Cycles) == 0 {
		t.Fatal("expected cycle a -> b -> a to be detected")
	}
	if len(res.UnresolvedRefs) != 1 || res.UnresolvedRefs[0] != "missing_node" {
		t.Fatalf("expected missing_node unresolved, got %+v", res.UnresolvedRefs)
	}
	if res.MaxDepth < 2 {
		t.Fatalf("expected depth >= 2, got %d", res.MaxDepth)
	}

	capped := Build("scn2", nets, m, "https://ex.example", 500, 1)
	if !capped.LimitExceeded {
		t.Fatal("expected edge limit exceeded flag when maxEdges=1")
	}
}
