package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/events"
	"github.com/agenttrust/agenttrust/internal/fetch"
	"github.com/agenttrust/agenttrust/internal/httpapi"
	mcpserver "github.com/agenttrust/agenttrust/internal/mcp"
	"github.com/agenttrust/agenttrust/internal/rules"
	"github.com/agenttrust/agenttrust/internal/scan"
	"github.com/agenttrust/agenttrust/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func setupTestServer(t *testing.T, dataDir string) (*httptest.Server, *store.Store, string) {
	t.Helper()
	cfg := config.Config{
		Env:                    "test",
		ListenAddr:             "127.0.0.1:0",
		DataDir:                dataDir,
		LogLevel:               "error",
		MaxConcurrentScans:     2,
		MaxConcurrentFetches:   4,
		MaxFetchesPerOrigin:    2,
		RuleWorkers:            2,
		HTTPTimeout:            5 * time.Second,
		TotalTimeout:           20 * time.Second,
		MaxResponseBytes:       5 * 1024 * 1024,
		MaxRedirects:           5,
		MaxNetworksPerSite:     20,
		MaxAgentsPerNetwork:    500,
		MaxGraphEdges:          2000,
		AllowLoopback:          true,
		AllowNonLoopbackListen: false,
		EnableMCP:              true,
		MCPRateLimitPerMinute:  100,
		ProfileVersion:         "0.3",
		OpenAgenticDir:         filepath.Join("..", "..", "open-agentic"),
		FrontendDistDir:        filepath.Join("..", "..", "frontend", "dist"),
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	reg := rules.DefaultRegistry()
	hub := events.NewHub()
	fc := fetch.NewClient(4, 2, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := scan.NewOrchestrator(cfg, st, fc, reg, hub, logger)
	mcpH := mcpserver.NewHandler(cfg, reg, orch)
	tok := "test-local-token-123"
	srv := httpapi.NewServer(cfg, st, orch, reg, hub, mcpH, tok, logger)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		orch.Shutdown(context.Background())
		ts.Close()
		_ = st.Close()
	})
	return ts, st, tok
}

func startFixtureSite(t *testing.T, dir string) *httptest.Server {
	t.Helper()
	abs := filepath.Join("..", "..", "tests", "fixtures", dir)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
		http.FileServer(http.Dir(abs)).ServeHTTP(w, r)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

func TestEndToEnd_ScanPersistenceCompareExportAndSecurity(t *testing.T) {
	dataDir := t.TempDir()
	ts, _, tok := setupTestServer(t, dataDir)
	vulnSite := startFixtureSite(t, "vulnerable_site")
	hardSite := startFixtureSite(t, "hardened_site")

	// 1. Health & Readiness
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz failed: %v %v", resp, err)
	}
	resp.Body.Close()

	// 2. Local API CSRF protection: missing token must return 403
	noTokReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans", strings.NewReader(`{"target_url":"`+vulnSite.URL+`"}`))
	noTokResp, err := http.DefaultClient.Do(noTokReq)
	if err != nil || noTokResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without local token, got %v err=%v", noTokResp.StatusCode, err)
	}
	noTokResp.Body.Close()

	// Helper for authenticated API calls
	doScan := func(targetURL string) string {
		payload, _ := json.Marshal(map[string]any{
			"target_url": targetURL,
			"mode":       "passive",
			"options":    map[string]any{"allow_insecure_http": true, "check_browser_cors": true},
		})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans", bytes.NewReader(payload))
		req.Header.Set("X-AgentTrust-Token", tok)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusAccepted {
			t.Fatalf("create scan failed: status=%d err=%v", r.StatusCode, err)
		}
		var body struct {
			ScanID string `json:"scan_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		r.Body.Close()

		// Poll scan status until terminal
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			gr, _ := http.Get(ts.URL + "/api/v1/scans/" + body.ScanID)
			var gBody struct {
				Scan struct {
					Status    string `json:"status"`
					RiskIndex int    `json:"risk_index"`
				} `json:"scan"`
			}
			_ = json.NewDecoder(gr.Body).Decode(&gBody)
			gr.Body.Close()
			if gBody.Scan.Status == "COMPLETED" || gBody.Scan.Status == "COMPLETED_WITH_WARNINGS" {
				return body.ScanID
			}
			if gBody.Scan.Status == "FAILED" {
				t.Fatalf("scan %s failed unexpectedly", body.ScanID)
			}
			time.Sleep(40 * time.Millisecond)
		}
		t.Fatalf("scan %s timed out", body.ScanID)
		return ""
	}

	vulnID := doScan(vulnSite.URL + "/vulnerable_shop")
	hardID := doScan(hardSite.URL + "/hardened_guide")

	// 2b. Test explicit consent-gated post-scan peer expansion (§5.5)
	badPeerReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans/"+vulnID+"/expand-peer",
		strings.NewReader(`{"peer_url":"`+hardSite.URL+`/hardened_guide","allow_insecure_http":true,"consent_confirmed":false}`))
	badPeerReq.Header.Set("X-AgentTrust-Token", tok)
	badPeerResp, err := http.DefaultClient.Do(badPeerReq)
	if err != nil || badPeerResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 without consent_confirmed, got status=%d err=%v", badPeerResp.StatusCode, err)
	}
	badPeerResp.Body.Close()

	expReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans/"+vulnID+"/expand-peer",
		strings.NewReader(`{"peer_url":"`+hardSite.URL+`/hardened_guide","allow_insecure_http":true,"consent_confirmed":true}`))
	expReq.Header.Set("X-AgentTrust-Token", tok)
	expResp, err := http.DefaultClient.Do(expReq)
	if err != nil || expResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(expResp.Body)
		t.Fatalf("expand-peer failed: status=%d body=%s err=%v", expResp.StatusCode, string(b), err)
	}
	expResp.Body.Close()

	// 3. Compare vulnerable vs hardened
	cmpReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/scans/"+vulnID+"/compare/"+hardID, nil)
	cmpReq.Header.Set("X-AgentTrust-Token", tok)
	cmpResp, err := http.DefaultClient.Do(cmpReq)
	if err != nil || cmpResp.StatusCode != 200 {
		t.Fatalf("compare failed: %v", err)
	}
	var cmpData struct {
		RiskDelta        int   `json:"risk_delta"`
		ResolvedFindings []any `json:"resolved_findings"`
	}
	_ = json.NewDecoder(cmpResp.Body).Decode(&cmpData)
	cmpResp.Body.Close()
	if cmpData.RiskDelta >= 0 || len(cmpData.ResolvedFindings) == 0 {
		t.Fatalf("expected negative risk_delta and resolved findings when hardening, got %+v", cmpData)
	}

	// 4. Export Markdown, JSON & HTML reports
	mdResp, err := http.Get(ts.URL + "/api/v1/scans/" + vulnID + "/export?format=markdown")
	if err != nil || mdResp.StatusCode != 200 {
		t.Fatalf("markdown export failed: %v", err)
	}
	mdBytes, _ := io.ReadAll(mdResp.Body)
	mdResp.Body.Close()
	if !strings.Contains(string(mdBytes), "AT-DATA-004") || strings.Contains(string(mdBytes), "99887766554433221100aabbccddeeff") {
		t.Fatalf("unexpected markdown export contents")
	}

	htmlResp, err := http.Get(ts.URL + "/api/v1/scans/" + vulnID + "/export?format=html")
	if err != nil || htmlResp.StatusCode != 200 || !strings.Contains(htmlResp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("html export failed: status=%d err=%v", htmlResp.StatusCode, err)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	if !strings.Contains(string(htmlBytes), "Trust Score") || !strings.Contains(string(htmlBytes), "AT-DATA-004") {
		t.Fatalf("unexpected html export contents")
	}

	// 5. Persistence across Store reopen
	st2, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	persisted, err := st2.GetScan(context.Background(), vulnID)
	_ = st2.Close()
	if err != nil || persisted == nil || persisted.RiskIndex < 50 {
		t.Fatalf("persisted scan verification failed: %+v err=%v", persisted, err)
	}

	// 6. Verify Open Agentic Web public artifacts are served with CORS (including OPTIONS preflight on /runtime/)
	manResp, err := http.Get(ts.URL + "/agent-manifest.json")
	if err != nil || manResp.StatusCode != 200 || manResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("manifest CORS check failed: status=%d acao=%q", manResp.StatusCode, manResp.Header.Get("Access-Control-Allow-Origin"))
	}
	manResp.Body.Close()

	optReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/runtime/index.js", nil)
	optReq.Header.Set("Origin", "https://caller.example")
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil || optResp.StatusCode != http.StatusNoContent || optResp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("runtime OPTIONS preflight failed: status=%d acao=%q err=%v", optResp.StatusCode, optResp.Header.Get("Access-Control-Allow-Origin"), err)
	}
	optResp.Body.Close()

	// 7. MCP Client verification via official Go MCP SDK
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: ts.URL + "/mcp",
	}, nil)
	if err != nil {
		t.Fatalf("MCP connect failed: %v", err)
	}
	defer session.Close()

	toolsList, err := session.ListTools(context.Background(), nil)
	if err != nil || len(toolsList.Tools) < 4 {
		t.Fatalf("expected >=4 MCP tools, got %+v err=%v", toolsList, err)
	}

	toolRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "lookup_security_rule",
		Arguments: map[string]any{"rule_id": "AT-PEER-002"},
	})
	if err != nil || toolRes.IsError {
		t.Fatalf("MCP lookup_security_rule failed: %+v err=%v", toolRes, err)
	}

	demoRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "get_demo_report",
		Arguments: map[string]any{"demo_id": "vulnerable"},
	})
	if err != nil || demoRes.IsError {
		t.Fatalf("MCP get_demo_report failed: %+v err=%v", demoRes, err)
	}

	// Verify static artifact analysis via MCP
	manRaw, _ := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "hardened_site", "agent-manifest.json"))
	netRaw, _ := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "hardened_site", "hardened_guide.network.json"))
	anaRes, err := session.CallTool(context.Background(), &mcp.CallToolParams{
		Name: "analyze_agent_artifacts",
		Arguments: map[string]any{
			"manifest_json": string(manRaw),
			"network_json":  string(netRaw),
		},
	})
	if err != nil || anaRes.IsError {
		t.Fatalf("MCP analyze_agent_artifacts failed: %+v err=%v", anaRes, err)
	}
}

func TestPublicHostingSecurityControls_PasswordGateAndDemoMode(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.Config{
		Env:                    "test",
		ListenAddr:             "0.0.0.0:8787",
		DataDir:                dataDir,
		LogLevel:               "error",
		MaxConcurrentScans:     2,
		MaxConcurrentFetches:   4,
		MaxFetchesPerOrigin:    2,
		RuleWorkers:            2,
		HTTPTimeout:            5 * time.Second,
		TotalTimeout:           20 * time.Second,
		MaxResponseBytes:       5 * 1024 * 1024,
		MaxRedirects:           5,
		MaxNetworksPerSite:     20,
		MaxAgentsPerNetwork:    500,
		MaxGraphEdges:          2000,
		AllowLoopback:          false,
		AllowNonLoopbackListen: true,
		AllowedHosts:           []string{"agenttrust-api.onrender.com"},
		AllowedOrigins:         []string{"https://agenttrust.vercel.app"},
		AccessPassword:         "judge-pass-123",
		PublicDemoMode:         true,
		EnableMCP:              true,
		MCPRateLimitPerMinute:  100,
		ProfileVersion:         "0.3",
		OpenAgenticDir:         filepath.Join("..", "..", "open-agentic"),
		FrontendDistDir:        filepath.Join("..", "..", "frontend", "dist"),
		LLMProvider:            "openai_compatible",
		LLMBaseURL:             "https://llm.example/v1",
		LLMModel:               "gpt-4o-mini",
		LLMAPIKeys:             []string{"sk-server-secret-value"},
		LLMTimeout:             10 * time.Second,
	}
	st, err := store.Open(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	reg := rules.DefaultRegistry()
	hub := events.NewHub()
	fc := fetch.NewClient(4, 2, nil)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := scan.NewOrchestrator(cfg, st, fc, reg, hub, logger)
	mcpH := mcpserver.NewHandler(cfg, reg, orch)
	srv := httpapi.NewServer(cfg, st, orch, reg, hub, mcpH, "instance-secret-tok", logger)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		orch.Shutdown(context.Background())
		ts.Close()
		_ = st.Close()
	})

	// 1. Disallowed Host header must be rejected with 403 INVALID_HOST.
	badHostReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/healthz", nil)
	badHostReq.Host = "evil-host.example"
	badHostResp, err := http.DefaultClient.Do(badHostReq)
	if err != nil || badHostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Host header, got %v err=%v", badHostResp.StatusCode, err)
	}
	badHostResp.Body.Close()

	// 2. Allowed Host: /healthz, /agent-manifest.json, and /mcp remain open without password.
	for _, path := range []string{"/healthz", "/readyz", "/agent-manifest.json"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Host = "agenttrust-api.onrender.com"
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on public route %s, got status=%d err=%v", path, r.StatusCode, err)
		}
		r.Body.Close()
	}

	// 3. /api/v1/session reports auth_required=true, authenticated=false, hides local_token, sets Vercel CORS headers.
	sessReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/session", nil)
	sessReq.Host = "agenttrust-api.onrender.com"
	sessReq.Header.Set("Origin", "https://agenttrust.vercel.app")
	sessResp, err := http.DefaultClient.Do(sessReq)
	if err != nil || sessResp.StatusCode != http.StatusOK {
		t.Fatalf("session failed: %v", err)
	}
	if sessResp.Header.Get("Access-Control-Allow-Origin") != "https://agenttrust.vercel.app" ||
		sessResp.Header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("missing expected CORS headers on /api/v1/session")
	}
	var sessBody struct {
		AuthRequired   bool   `json:"auth_required"`
		Authenticated  bool   `json:"authenticated"`
		PublicDemoMode bool   `json:"public_demo_mode"`
		LocalToken     string `json:"local_token"`
	}
	_ = json.NewDecoder(sessResp.Body).Decode(&sessBody)
	sessResp.Body.Close()
	if !sessBody.AuthRequired || sessBody.Authenticated || !sessBody.PublicDemoMode || sessBody.LocalToken != "" {
		t.Fatalf("unexpected locked session payload: %+v", sessBody)
	}

	// 4. Unauthenticated /api/v1/scans must fail with 401 AUTH_REQUIRED.
	unauthReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	unauthReq.Host = "agenttrust-api.onrender.com"
	unauthResp, err := http.DefaultClient.Do(unauthReq)
	if err != nil || unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 AUTH_REQUIRED, got %v err=%v", unauthResp.StatusCode, err)
	}
	unauthResp.Body.Close()

	// 5. Wrong password fails 401; valid password unlocks and returns auth_token + local_token.
	badUnlockReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/unlock", strings.NewReader(`{"password":"wrong"}`))
	badUnlockReq.Host = "agenttrust-api.onrender.com"
	badUnlockReq.Header.Set("Origin", "https://agenttrust.vercel.app")
	badUnlockResp, _ := http.DefaultClient.Do(badUnlockReq)
	if badUnlockResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", badUnlockResp.StatusCode)
	}
	badUnlockResp.Body.Close()

	unlockReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/unlock", strings.NewReader(`{"password":"judge-pass-123"}`))
	unlockReq.Host = "agenttrust-api.onrender.com"
	unlockReq.Header.Set("Origin", "https://agenttrust.vercel.app")
	unlockResp, err := http.DefaultClient.Do(unlockReq)
	if err != nil || unlockResp.StatusCode != http.StatusOK {
		t.Fatalf("unlock failed: status=%d err=%v", unlockResp.StatusCode, err)
	}
	var unlockBody struct {
		Authenticated bool   `json:"authenticated"`
		AuthToken     string `json:"auth_token"`
		LocalToken    string `json:"local_token"`
	}
	_ = json.NewDecoder(unlockResp.Body).Decode(&unlockBody)
	unlockResp.Body.Close()
	if !unlockBody.Authenticated || unlockBody.AuthToken == "" || unlockBody.LocalToken != "instance-secret-tok" {
		t.Fatalf("unexpected unlock response: %+v", unlockBody)
	}

	// 6. Authenticated /api/v1/scans succeeds with Bearer auth_token.
	scansReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans", nil)
	scansReq.Host = "agenttrust-api.onrender.com"
	scansReq.Header.Set("Authorization", "Bearer "+unlockBody.AuthToken)
	scansResp, err := http.DefaultClient.Do(scansReq)
	if err != nil || scansResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /api/v1/scans, got %d err=%v", scansResp.StatusCode, err)
	}
	scansResp.Body.Close()

	// 7. PublicDemoMode disables server-side .env LLM endpoints (/api/v1/assistant/env*).
	envStatusReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/assistant/env", nil)
	envStatusReq.Host = "agenttrust-api.onrender.com"
	envStatusReq.Header.Set("Authorization", "Bearer "+unlockBody.AuthToken)
	envStatusResp, _ := http.DefaultClient.Do(envStatusReq)
	var envBody struct {
		Configured bool `json:"configured"`
		KeyCount   int  `json:"key_count"`
	}
	_ = json.NewDecoder(envStatusResp.Body).Decode(&envBody)
	envStatusResp.Body.Close()
	if envBody.Configured || envBody.KeyCount != 0 {
		t.Fatalf("expected server-side LLM disabled in PublicDemoMode, got %+v", envBody)
	}

	for _, ep := range []string{"/api/v1/assistant/env/test", "/api/v1/assistant/env/explain"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+ep, strings.NewReader(`{"prompt":"hi"}`))
		req.Host = "agenttrust-api.onrender.com"
		req.Header.Set("Origin", "https://agenttrust.vercel.app")
		req.Header.Set("Authorization", "Bearer "+unlockBody.AuthToken)
		req.Header.Set("X-AgentTrust-Token", unlockBody.LocalToken)
		r, err := http.DefaultClient.Do(req)
		if err != nil || r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 PUBLIC_DEMO_MODE on %s, got %d err=%v", ep, r.StatusCode, err)
		}
		r.Body.Close()
	}

	// 8. Logout endpoint returns authenticated=false.
	outReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/logout", strings.NewReader(`{}`))
	outReq.Host = "agenttrust-api.onrender.com"
	outReq.Header.Set("Origin", "https://agenttrust.vercel.app")
	outResp, err := http.DefaultClient.Do(outReq)
	if err != nil || outResp.StatusCode != http.StatusOK {
		t.Fatalf("logout failed: status=%d err=%v", outResp.StatusCode, err)
	}
	outResp.Body.Close()

	// 9. auth_token query param is rejected on non-SSE/export API routes, allowed on export.
	qScanReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans?auth_token="+unlockBody.AuthToken, nil)
	qScanReq.Host = "agenttrust-api.onrender.com"
	qScanResp, err := http.DefaultClient.Do(qScanReq)
	if err != nil || qScanResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for auth_token query param on /api/v1/scans, got %d err=%v", qScanResp.StatusCode, err)
	}
	qScanResp.Body.Close()

	// 10. Invalid pagination params return 400.
	badPageReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/scans?offset=-1", nil)
	badPageReq.Host = "agenttrust-api.onrender.com"
	badPageReq.Header.Set("Authorization", "Bearer "+unlockBody.AuthToken)
	badPageResp, err := http.DefaultClient.Do(badPageReq)
	if err != nil || badPageResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative offset, got %d err=%v", badPageResp.StatusCode, err)
	}
	badPageResp.Body.Close()

	// 11. Path traversal probes cannot read repository files via handleFrontend.
	travReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/../../go.mod", nil)
	travReq.Host = "agenttrust-api.onrender.com"
	travClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	travResp, err := travClient.Do(travReq)
	if err != nil {
		t.Fatalf("traversal probe request failed: %v", err)
	}
	travBody := make([]byte, 256)
	n, _ := travResp.Body.Read(travBody)
	travResp.Body.Close()
	if strings.Contains(string(travBody[:n]), "module github.com/agenttrust") {
		t.Fatalf("traversal probe leaked go.mod")
	}

	// 12. Repeated failed unlock attempts trigger HTTP 429 RATE_LIMITED after 10 failures.
	for i := 0; i < 11; i++ {
		bfReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/unlock", strings.NewReader(`{"password":"wrong"}`))
		bfReq.Host = "agenttrust-api.onrender.com"
		bfReq.Header.Set("Origin", "https://agenttrust.vercel.app")
		bfResp, err := http.DefaultClient.Do(bfReq)
		if err != nil {
			t.Fatalf("unlock attempt %d failed: %v", i, err)
		}
		bfResp.Body.Close()
		if i < 10 && bfResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 before threshold at attempt %d, got %d", i, bfResp.StatusCode)
		}
		if i == 10 && bfResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 RATE_LIMITED on 11th attempt after 10 failures, got %d", bfResp.StatusCode)
		}
	}
}

func TestAuthRateLimiter_TrustProxy(t *testing.T) {
	runCase := func(trustProxy bool) *httptest.Server {
		t.Helper()
		dataDir := t.TempDir()
		cfg := config.Config{
			Env:                    "test",
			ListenAddr:             "127.0.0.1:0",
			DataDir:                dataDir,
			LogLevel:               "error",
			MaxConcurrentScans:     2,
			MaxConcurrentFetches:   2,
			MaxFetchesPerOrigin:    2,
			RuleWorkers:            2,
			HTTPTimeout:            5 * time.Second,
			TotalTimeout:           15 * time.Second,
			MaxResponseBytes:       1 << 20,
			MaxRedirects:           3,
			MaxNetworksPerSite:     5,
			MaxAgentsPerNetwork:    50,
			MaxGraphEdges:          200,
			AllowNonLoopbackListen: true,
			TrustProxy:             trustProxy,
			AllowedHosts:           []string{"agenttrust-api.onrender.com"},
			AllowedOrigins:         []string{"https://agenttrust.vercel.app"},
			AccessPassword:         "proxy-pass",
			EnableMCP:              true,
			MCPRateLimitPerMinute:  2,
			ProfileVersion:         "0.3",
			LLMProvider:            "openai_compatible",
			LLMTimeout:             5 * time.Second,
		}
		st, err := store.Open(dataDir)
		if err != nil {
			t.Fatal(err)
		}
		reg := rules.DefaultRegistry()
		hub := events.NewHub()
		orch := scan.NewOrchestrator(cfg, st, fetch.NewClient(2, 1, nil), reg, hub, slog.New(slog.NewTextHandler(io.Discard, nil)))
		mcpH := mcpserver.NewHandler(cfg, reg, orch)
		srv := httpapi.NewServer(cfg, st, orch, reg, hub, mcpH, "tok", slog.New(slog.NewTextHandler(io.Discard, nil)))
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(func() {
			orch.Shutdown(context.Background())
			ts.Close()
			_ = st.Close()
		})
		return ts
	}

	attemptUnlock := func(ts *httptest.Server, pw, xff string) int {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/unlock", strings.NewReader(`{"password":"`+pw+`"}`))
		req.Host = "agenttrust-api.onrender.com"
		req.Header.Set("Origin", "https://agenttrust.vercel.app")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// With TrustProxy=true, rightmost proxy-appended IP cannot be bypassed via spoofed leftmost XFF entries.
	tsProxy := runCase(true)
	for i := 0; i < 10; i++ {
		spoofedLeft := "203.0.113." + string(rune('1'+i))
		if code := attemptUnlock(tsProxy, "wrong", spoofedLeft+", 198.51.100.10"); code != http.StatusUnauthorized {
			t.Fatalf("trustProxy=true attempt %d expected 401, got %d", i, code)
		}
	}
	if code := attemptUnlock(tsProxy, "wrong", "203.0.113.99, 198.51.100.10"); code != http.StatusTooManyRequests {
		t.Fatalf("trustProxy=true expected 429 on 11th request for rightmost IP 198.51.100.10, got %d", code)
	}
	if code := attemptUnlock(tsProxy, "proxy-pass", "198.51.100.20"); code != http.StatusOK {
		t.Fatalf("trustProxy=true expected distinct client 198.51.100.20 to still unlock (200), got %d", code)
	}

	// With TrustProxy=false, X-Forwarded-For is ignored so client header spoofing cannot evade lockout.
	tsDirect := runCase(false)
	for i := 0; i < 10; i++ {
		if code := attemptUnlock(tsDirect, "wrong", "198.51.100."+string(rune('1'+i))); code != http.StatusUnauthorized {
			t.Fatalf("trustProxy=false attempt %d expected 401, got %d", i, code)
		}
	}
	if code := attemptUnlock(tsDirect, "wrong", "198.51.100.250"); code != http.StatusTooManyRequests {
		t.Fatalf("trustProxy=false expected 429 ignoring X-Forwarded-For, got %d", code)
	}

	// /mcp rate limiter also isolates clients by rightmost XFF when TrustProxy=true.
	callMCP := func(xff string) int {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup_security_rule","arguments":{"rule_id":"AT-PUB-001"}}}`
		req, _ := http.NewRequest(http.MethodPost, tsProxy.URL+"/mcp", strings.NewReader(body))
		req.Host = "agenttrust-api.onrender.com"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := callMCP("198.51.100.30"); code != http.StatusOK {
		t.Fatalf("expected /mcp #1 200, got %d", code)
	}
	if code := callMCP("203.0.113.5, 198.51.100.30"); code != http.StatusOK {
		t.Fatalf("expected /mcp #2 200, got %d", code)
	}
	if code := callMCP("203.0.113.9, 198.51.100.30"); code != http.StatusTooManyRequests {
		t.Fatalf("expected /mcp #3 429 for 198.51.100.30, got %d", code)
	}
	if code := callMCP("198.51.100.31"); code != http.StatusOK {
		t.Fatalf("expected distinct /mcp client 198.51.100.31 to succeed (200), got %d", code)
	}
}
