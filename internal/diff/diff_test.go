package diff

import (
	"testing"

	"github.com/agenttrust/agenttrust/internal/model"
)

func TestCompare_IgnoresJSONKeyOrderAndDetectsSemanticDrift(t *testing.T) {
	base := ScanSnapshot{
		Run: model.ScanRun{ID: "s1", TrustScore: 70, RiskIndex: 30, CoveragePercent: 80},
		Agents: []model.Agent{
			{
				AgentName:          "front",
				IsFrontAgent:       true,
				InstructionHash:    "hash1",
				FunctionSchemaJSON: `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}}}`,
			},
		},
		Findings: []model.Finding{{ID: "f1", DedupKey: "AT-EXEC-001|net|/"}},
	}

	// Same schema with reordered keys -> NO schema change!
	same := ScanSnapshot{
		Run: model.ScanRun{ID: "s2", TrustScore: 70, RiskIndex: 30, CoveragePercent: 80},
		Agents: []model.Agent{
			{
				AgentName:          "front",
				IsFrontAgent:       true,
				InstructionHash:    "hash1",
				FunctionSchemaJSON: `{"properties":{"b":{"type":"integer"},"a":{"type":"string"}},"type":"object"}`,
			},
		},
		Findings: []model.Finding{{ID: "f1", DedupKey: "AT-EXEC-001|net|/"}},
	}
	resSame := Compare(base, same)
	if len(resSame.Changes) != 0 {
		t.Fatalf("expected 0 changes for key-reordered JSON, got %+v", resSame.Changes)
	}

	// Semantic changes: instruction changed, agent added, finding resolved.
	changed := ScanSnapshot{
		Run: model.ScanRun{ID: "s3", TrustScore: 90, RiskIndex: 10, CoveragePercent: 95},
		Agents: []model.Agent{
			{
				AgentName:          "front",
				IsFrontAgent:       true,
				InstructionHash:    "hash2",
				FunctionSchemaJSON: `{"type":"object","properties":{"a":{"type":"string"}}}`,
			},
			{AgentName: "helper", IsFrontAgent: false},
		},
	}
	resDiff := Compare(base, changed)
	if resDiff.TrustDelta != 20 || resDiff.RiskDelta != -20 || len(resDiff.ResolvedFindings) != 1 || len(resDiff.Changes) < 3 {
		t.Fatalf("expected semantic drift detected, got %+v", resDiff)
	}
}
