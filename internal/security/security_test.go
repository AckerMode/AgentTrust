package security

import (
	"net/http/httptest"
	"testing"
)

func TestValidateHostHeaderAndOriginAllowlist(t *testing.T) {
	reqLocal := httptest.NewRequest("GET", "http://127.0.0.1:8787/api/v1/session", nil)
	reqLocal.Host = "127.0.0.1:8787"
	if !ValidateHostHeader(reqLocal, false, nil) {
		t.Fatal("expected loopback Host allowed")
	}

	reqPub := httptest.NewRequest("GET", "https://agenttrust-api.onrender.com/api/v1/session", nil)
	reqPub.Host = "agenttrust-api.onrender.com"
	if ValidateHostHeader(reqPub, false, nil) {
		t.Fatal("expected non-loopback host rejected when allowNonLoopback=false")
	}
	if !ValidateHostHeader(reqPub, true, []string{"agenttrust-api.onrender.com"}) {
		t.Fatal("expected explicit allowed host accepted")
	}
	if ValidateHostHeader(reqPub, true, []string{"other.onrender.com"}) {
		t.Fatal("expected mismatched host rejected even with allowNonLoopback=true when allowlist set")
	}

	reqPub.Header.Set("Origin", "https://agenttrust.vercel.app")
	if ValidateSameOrigin(reqPub, nil) {
		t.Fatal("expected cross-origin rejected without allowlist")
	}
	if !ValidateSameOrigin(reqPub, []string{"https://agenttrust.vercel.app/"}) {
		t.Fatal("expected configured Vercel origin allowed")
	}
}

func TestAccessPasswordToken(t *testing.T) {
	tok := SignAuthToken("instance-secret", "hunter2")
	if !VerifyAuthToken("instance-secret", "hunter2", tok) {
		t.Fatal("expected signed token to verify")
	}
	if VerifyAuthToken("instance-secret", "wrong", tok) {
		t.Fatal("expected wrong password to fail verification")
	}
	if VerifyAuthToken("other-secret", "hunter2", tok) {
		t.Fatal("expected wrong instance secret to fail verification")
	}
}

func TestRedactLiLightKey(t *testing.T) {
	raw := "upstream failure using Bearer ll_live_abc123456789xyz token"
	redacted, matches := ScanAndRedact(raw)
	if len(matches) == 0 {
		t.Fatal("expected lilight key to match redaction rules")
	}
	if redacted == raw {
		t.Fatal("expected lilight key to be masked in redacted output")
	}
}
