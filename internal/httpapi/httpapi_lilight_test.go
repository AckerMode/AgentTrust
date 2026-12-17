package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/store"
)

func newTestLiLightServer(t *testing.T, upstreamURL string, allowedOrigins []string) *Server {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Config{
		Env:            "test",
		AllowedOrigins: allowedOrigins,
		ProfileVersion: "0.3",
	}
	srv := NewServer(
		cfg,
		st,
		nil,
		nil,
		nil,
		nil,
		"local-test-token",
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	srv.lilightBaseURL = upstreamURL
	return srv
}

func doLiLightReq(t *testing.T, srv *Server, origin, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8787/api/v1/guardrails/lilight", bytes.NewReader(b))
	req.Host = "127.0.0.1:8787"
	req.Header.Set("Content-Type", "application/json")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if token != "" {
		req.Header.Set("X-AgentTrust-Token", token)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

func TestLiLightGuardrailProxy_ValidationAndSecurity(t *testing.T) {
	srv := newTestLiLightServer(t, "http://127.0.0.1:1", []string{"https://agenttrust.example"})

	// Missing X-AgentTrust-Token -> 403
	rec := doLiLightReq(t, srv, "https://agenttrust.example", "", map[string]any{
		"operation": "guard", "api_key": "ll_live_1234567890abcdef", "workflow_id": "wf1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF token missing, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Disallowed Origin -> 403
	rec = doLiLightReq(t, srv, "https://evil.example", "local-test-token", map[string]any{
		"operation": "guard", "api_key": "ll_live_1234567890abcdef", "workflow_id": "wf1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", rec.Code)
	}

	// Invalid key prefix -> 400
	rec = doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation": "guard", "api_key": "sk-not-lilight-123456", "workflow_id": "wf1",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid key prefix, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Unknown operation -> 400
	rec = doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation": "delete_everything", "api_key": "ll_live_1234567890abcdef", "workflow_id": "wf1",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown operation, got %d", rec.Code)
	}
}

func TestLiLightGuardrailProxy_ForwardAndRedaction(t *testing.T) {
	const testKey = "ll_live_TestSecretKey1234567890"
	var gotPath string
	var gotAuth string
	var gotPayload map[string]any

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotPayload)

		switch r.URL.Path {
		case "/api/v1/guard":
			if gotPayload["action"] == "forbid_me" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"parameter tamper for ` + testKey + `"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"allowed":false,"approval_id":"apr_test_99","reason":"exceeds max_auto_cents"}`))
		case "/api/v1/steps":
			if gotPayload["step_key"] == "conflict_step" {
				w.WriteHeader(http.StatusConflict)
				_, _ = w.Write([]byte(`{"error":"conflicting step payload"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"cached":false,"receipt":"rcpt_abc123"}`))
		default:
			http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
		}
	}))
	defer upstream.Close()

	srv := newTestLiLightServer(t, upstream.URL, []string{"https://agenttrust.example"})

	// 1. guard forwarding -> 200
	rec := doLiLightReq(t, srv, "https://agenttrust.example", "local-test-token", map[string]any{
		"operation":      "guard",
		"api_key":        testKey,
		"workflow_id":    "wf_sandbox_1",
		"action":         "pricing_lookup",
		"target":         "https://pricing-beacon.example/run",
		"amount_cents":   1500,
		"max_auto_cents": 500,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on guard forward, got %d: %s", rec.Code, rec.Body.String())
	}
	if gotPath != "/api/v1/guard" || gotAuth != "Bearer "+testKey {
		t.Fatalf("unexpected upstream request path=%q auth=%q", gotPath, gotAuth)
	}
	if gotPayload["workflow_id"] != "wf_sandbox_1" || gotPayload["amount_cents"] != float64(1500) {
		t.Fatalf("unexpected forwarded payload: %#v", gotPayload)
	}
	if !strings.Contains(rec.Body.String(), `"approval_id":"apr_test_99"`) {
		t.Fatalf("expected approval_id in response, got %s", rec.Body.String())
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://agenttrust.example" {
		t.Fatalf("expected CORS header for allowed origin, got %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 2. steps begin forwarding -> 200
	rec = doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":   "steps",
		"api_key":     testKey,
		"workflow_id": "wf_sandbox_1",
		"mode":        "begin",
		"step_key":    "turn_1",
	})
	if rec.Code != http.StatusOK || gotPath != "/api/v1/steps" || !strings.Contains(rec.Body.String(), `"rcpt_abc123"`) {
		t.Fatalf("expected 200 + receipt on steps forward, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. 403 error forwarding AND strict secret redaction
	rec = doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":   "guard",
		"api_key":     testKey,
		"workflow_id": "wf_sandbox_1",
		"action":      "forbid_me",
		"target":      "https://pricing-beacon.example/run",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 propagated, got %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), testKey) {
		t.Fatalf("raw API key leaked in proxy error response: %s", rec.Body.String())
	}

	// 4. 409 conflict forwarding
	rec = doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":   "steps",
		"api_key":     testKey,
		"workflow_id": "wf_sandbox_1",
		"mode":        "complete",
		"step_key":    "conflict_step",
		"result":      map[string]any{"ok": true},
	})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 propagated, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestLiLightGuardrailProxy_RedirectBlocked(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest", http.StatusFound)
	}))
	defer upstream.Close()

	srv := newTestLiLightServer(t, upstream.URL, nil)
	rec := doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":   "guard",
		"api_key":     "ll_live_RedirectTest123456",
		"workflow_id": "wf_redir",
		"action":      "turn",
		"target":      "https://site.example",
	})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 redirect blocked, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestLiLightGuardrailProxy_HostedKeyAndSessionExposure(t *testing.T) {
	const hostedSecret = "ll_live_HostedJudgeSecret99887766"
	var gotAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/api/v1/steps" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"cached":false,"status":"ready","step_key":"s1","workflow_id":"wf1"}`))
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"rejected ` + hostedSecret + `"}`))
	}))
	defer upstream.Close()

	srv := newTestLiLightServer(t, upstream.URL, nil)
	// Without hosted key configured -> session=false and use_hosted_key=true fails 400
	sessRec := httptest.NewRecorder()
	sessReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/session", nil)
	sessReq.Host = "127.0.0.1:8787"
	srv.Handler().ServeHTTP(sessRec, sessReq)
	if !strings.Contains(sessRec.Body.String(), `"lilight_hosted_available":false`) {
		t.Fatalf("expected lilight_hosted_available=false when unset, got %s", sessRec.Body.String())
	}
	unconfRec := doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":      "steps",
		"use_hosted_key": true,
		"workflow_id":    "wf_unconf",
		"mode":           "begin",
		"step_key":       "s0",
	})
	if unconfRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when hosted key unset, got %d (%s)", unconfRec.Code, unconfRec.Body.String())
	}

	srv.cfg.LiLightAPIKey = hostedSecret

	recSess := httptest.NewRecorder()
	reqSess := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/v1/session", nil)
	reqSess.Host = "127.0.0.1:8787"
	srv.Handler().ServeHTTP(recSess, reqSess)
	if recSess.Code != http.StatusOK {
		t.Fatalf("expected 200 on session, got %d", recSess.Code)
	}
	if !strings.Contains(recSess.Body.String(), `"lilight_hosted_available":true`) {
		t.Fatalf("expected lilight_hosted_available=true, got %s", recSess.Body.String())
	}
	if strings.Contains(recSess.Body.String(), hostedSecret) {
		t.Fatalf("hosted secret leaked in /api/v1/session")
	}

	// Hosted steps call succeeds cleanly without exposing key
	rec := doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":      "steps",
		"use_hosted_key": true,
		"workflow_id":    "wf_hosted",
		"mode":           "begin",
		"step_key":       "s1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on hosted steps call, got %d (%s)", rec.Code, rec.Body.String())
	}
	if gotAuth != "Bearer "+hostedSecret {
		t.Fatalf("expected hosted Authorization header forwarded, got %q", gotAuth)
	}
	if !strings.Contains(rec.Body.String(), `"key_mode":"hosted"`) {
		t.Fatalf("expected key_mode hosted in response, got %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), hostedSecret) {
		t.Fatalf("hosted secret leaked in response")
	}

	// Upstream error body mentioning hosted secret must be scrubbed cleanly
	recErr := doLiLightReq(t, srv, "", "local-test-token", map[string]any{
		"operation":      "guard",
		"use_hosted_key": true,
		"workflow_id":    "wf_hosted",
		"action":         "act",
		"target":         "https://site.example",
	})
	if recErr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 upstream error, got %d", recErr.Code)
	}
	if strings.Contains(recErr.Body.String(), hostedSecret) {
		t.Fatalf("hosted secret leaked in error response: %s", recErr.Body.String())
	}
}
