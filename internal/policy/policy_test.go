package policy

import (
	"errors"
	"testing"
)

func TestEvaluateRequest_PrecedenceAndSecurityInvariants(t *testing.T) {
	prof := DefaultProfile()

	// 1. BYOK transfer is always DENIED.
	d := EvaluateRequest(EvalRequest{
		CallerOrigin: "https://a.example", DestinationOrigin: "https://b.example",
		TransferBYOKKey: true, OperationEffect: EffectRead,
	}, prof)
	if d.FinalDecision != DecisionDeny {
		t.Fatalf("expected DENY on BYOK transfer, got %s", d.FinalDecision)
	}

	// 2. Private IP destination is DENIED.
	d = EvaluateRequest(EvalRequest{
		CallerOrigin: "https://a.example", DestinationOrigin: "http://169.254.169.254/latest",
		IsRemote: true, OperationEffect: EffectRead,
	}, prof)
	if d.FinalDecision != DecisionDeny {
		t.Fatalf("expected DENY on metadata destination, got %s", d.FinalDecision)
	}

	// 2b. Same-origin local workbench self-node is permitted when not remote.
	d = EvaluateRequest(EvalRequest{
		CallerOrigin: "http://127.0.0.1:18787", DestinationOrigin: "http://127.0.0.1:18787",
		IsRemote: false, OriginKnown: true, OperationEffect: EffectRead,
	}, prof)
	if d.FinalDecision == DecisionDeny {
		t.Fatalf("expected same-origin self-node read not to trigger POL-DENY-PRIVATE-IP, got %+v", d)
	}

	// 3. Cross-boundary sly_data strips fields & requires approval for unapproved remote origin.
	d = EvaluateRequest(EvalRequest{
		CallerOrigin: "https://a.example", DestinationOrigin: "https://peer.example",
		IsRemote: true, OperationEffect: EffectRead,
		DataClassesRequested: []string{"session_token", "api_key"},
	}, prof)
	if d.FinalDecision != DecisionRequireApproval || len(d.FieldsRemoved) != 2 {
		t.Fatalf("expected REQUIRE_APPROVAL with 2 stripped fields, got %+v", d)
	}

	// 4. Approved remote read with sly_data strips private fields -> ALLOW_WITH_RESTRICTIONS.
	prof.AllowedOrigins = []string{"https://peer.example"}
	d = EvaluateRequest(EvalRequest{
		CallerOrigin: "https://a.example", DestinationOrigin: "https://peer.example",
		IsRemote: true, OriginKnown: true, UserApprovedOrigin: true,
		OperationEffect: EffectRead, DataClassesRequested: []string{"session_token"},
	}, prof)
	if d.FinalDecision != DecisionAllowWithRestrictions || len(d.FieldsRemoved) != 1 {
		t.Fatalf("expected ALLOW_WITH_RESTRICTIONS, got %+v", d)
	}

	// 5. Irreversible action requires approval even on allowed origin unless explicitly approved.
	d = EvaluateRequest(EvalRequest{
		CallerOrigin: "https://a.example", DestinationOrigin: "https://a.example",
		OperationEffect: EffectIrreversible, ToolName: "submit_order",
	}, prof)
	if d.FinalDecision != DecisionRequireApproval {
		t.Fatalf("expected REQUIRE_APPROVAL on irreversible op, got %s", d.FinalDecision)
	}
}

type mockAdapter struct {
	blocked  bool
	stripped []string
}

func (m *mockAdapter) BlockExecution(_ string) error           { m.blocked = true; return errors.New("blocked") }
func (m *mockAdapter) PromptApproval(_ []string) (bool, error) { return false, nil }
func (m *mockAdapter) StripPrivateFields(f []string) error     { m.stripped = f; return nil }

func TestEnforceDecision(t *testing.T) {
	ad := &mockAdapter{}
	dec := Decision{FinalDecision: DecisionDeny, Reason: "forbidden", FieldsRemoved: []string{"token"}}
	if err := EnforceDecision(dec, ad); err == nil || !ad.blocked || len(ad.stripped) != 1 {
		t.Fatalf("expected adapter to strip fields and block execution, got %+v err=%v", ad, err)
	}
}
