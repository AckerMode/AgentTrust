package risk

import (
	"testing"

	"github.com/agenttrust/agenttrust/internal/model"
)

func TestEvaluate_TrustScoreAndInsufficientEvidence(t *testing.T) {
	// Empty networks -> Insufficient evidence, never 100
	_, emptySum := Evaluate(nil, nil, nil, nil, model.NormalizedGraph{}, nil, nil, nil)
	if !emptySum.InsufficientEvidence || emptySum.TrustScore != 0 || emptySum.TrustClassification != "Insufficient evidence" {
		t.Fatalf("expected insufficient evidence score=0, got %+v", emptySum)
	}

	// Clean network -> TrustScore 100, High confidence, 6 category scores summing to 100
	nets := []model.AgentNetwork{{Name: "clean", Agents: []model.Agent{{AgentName: "front"}}}}
	_, cleanSum := Evaluate(nil, nil, nil, nets, model.NormalizedGraph{}, nil, nil, nil)
	if cleanSum.InsufficientEvidence || cleanSum.TrustScore != 100 || cleanSum.TrustClassification != "High confidence" {
		t.Fatalf("expected High confidence score=100, got %+v", cleanSum)
	}
	weightSum := 0
	for _, cs := range cleanSum.CategoryScores {
		weightSum += cs.Weight
	}
	if len(cleanSum.CategoryScores) != 6 || weightSum != 100 {
		t.Fatalf("expected 6 category scores summing to 100, got len=%d weightSum=%d", len(cleanSum.CategoryScores), weightSum)
	}

	// Critical (-25) + High (-15) confirmed deduplicated -> 100 - 40 = 60 ("Caution")
	findings := []model.Finding{
		{RuleID: "AT-DATA-004", Category: "DATA_CREDENTIALS", Severity: model.SevCritical, Confidence: model.ConfConfirmed, DedupKey: "k1"},
		{RuleID: "AT-DATA-004", Category: "DATA_CREDENTIALS", Severity: model.SevCritical, Confidence: model.ConfConfirmed, DedupKey: "k1"}, // duplicate key ignored
		{RuleID: "AT-PEER-002", Category: "PEER_DELEGATION", Severity: model.SevHigh, Confidence: model.ConfConfirmed, DedupKey: "k2"},
	}
	_, fSum := Evaluate(findings, nil, nil, nets, model.NormalizedGraph{}, nil, nil, nil)
	if fSum.TrustScore != 60 || fSum.TrustClassification != "Caution" || fSum.RiskIndex != 40 {
		t.Fatalf("expected TrustScore=60 Caution RiskIndex=40, got %+v", fSum)
	}
}
