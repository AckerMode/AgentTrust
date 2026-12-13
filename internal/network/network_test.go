package network

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateAgainstSchema_PinnedNeuroSAN(t *testing.T) {
	// Official built AgentTrust network must validate cleanly against pinned Neuro SAN schema.
	b, err := os.ReadFile(filepath.Join("..", "..", "open-agentic", "agenttrust.network.json"))
	if err != nil {
		t.Fatal(err)
	}
	issues, err := ValidateAgainstSchema(b)
	if err != nil {
		t.Fatalf("schema validator failed: %v", err)
	}
	if len(issues) > 0 {
		t.Fatalf("expected zero Neuro SAN schema issues on agenttrust.network.json, got %+v", issues)
	}

	// Invalid network missing required "tools" array must be rejected.
	badIssues, err := ValidateAgainstSchema([]byte(`{"metadata":{"description":"invalid"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(badIssues) == 0 {
		t.Fatal("expected schema validation failure when 'tools' is missing")
	}
}
