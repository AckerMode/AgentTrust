package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/security"
)

const (
	defaultLiLightBaseURL  = "https://lilight.ahixlight.com"
	liLightTimeout         = 10 * time.Second
	maxLiLightResponseBody = 1 << 20 // 1 MiB
)

func newLiLightHTTPClient() *http.Client {
	return &http.Client{
		Timeout: liLightTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type liLightProxyRequest struct {
	Operation    string          `json:"operation"`
	APIKey       string          `json:"api_key,omitempty"`
	UseHostedKey bool            `json:"use_hosted_key,omitempty"`
	WorkflowID   string          `json:"workflow_id"`
	Action       string          `json:"action,omitempty"`
	Target       string          `json:"target,omitempty"`
	AmountCents  int             `json:"amount_cents,omitempty"`
	MaxAutoCents int             `json:"max_auto_cents,omitempty"`
	ApprovalID   string          `json:"approval_id,omitempty"`
	Mode         string          `json:"mode,omitempty"`
	StepKey      string          `json:"step_key,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
}

// handleLiLightGuardrail forwards strictly validated runtime guardrail requests to LiLight (guard or steps)
// on behalf of browser callers when the upstream endpoint does not expose browser CORS headers.
// Visitor API keys are used strictly in-flight and redacted before any logging or error surface.
func (s *Server) handleLiLightGuardrail(w http.ResponseWriter, r *http.Request) {
	var req liLightProxyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, r, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return
	}

	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" {
		apiKey = strings.TrimSpace(r.Header.Get("X-LiLight-Key"))
	}
	keyMode := "byok"
	if apiKey == "" && req.UseHostedKey {
		hosted := strings.TrimSpace(s.cfg.LiLightAPIKey)
		if hosted == "" {
			writeErr(w, r, http.StatusBadRequest, "MISSING_LILIGHT_KEY", "Hosted LiLight guardrail key is not configured on backend; supply a visitor ll_live_... key")
			return
		}
		if s.liLightHostedLimiter != nil {
			clientIP := security.ClientIP(r, s.cfg.TrustProxy)
			if !s.liLightHostedLimiter.allow(clientIP) {
				w.Header().Set("Retry-After", "60")
				writeErr(w, r, http.StatusTooManyRequests, "RATE_LIMITED", "hosted LiLight request quota exceeded for this client IP; retry later or supply your own BYOK key")
				return
			}
			s.liLightHostedLimiter.recordFailure(clientIP)
		}
		apiKey = hosted
		keyMode = "hosted"
	}
	if apiKey == "" {
		writeErr(w, r, http.StatusBadRequest, "MISSING_LILIGHT_KEY", "LiLight API key (ll_live_...) is required")
		return
	}
	if strings.ContainsAny(apiKey, " \t\r\n") || (!strings.HasPrefix(apiKey, "ll_live_") && !strings.HasPrefix(apiKey, "ll_test_")) || len(apiKey) < 12 {
		writeErr(w, r, http.StatusBadRequest, "INVALID_LILIGHT_KEY", "LiLight API key must start with ll_live_ or ll_test_")
		return
	}

	wf := strings.TrimSpace(req.WorkflowID)
	if wf == "" || len(wf) > 200 {
		writeErr(w, r, http.StatusBadRequest, "INVALID_WORKFLOW_ID", "workflow_id must be 1..200 characters")
		return
	}

	op := strings.ToLower(strings.TrimSpace(req.Operation))
	var upstreamPath string
	var forwardPayload map[string]any

	switch op {
	case "guard":
		act := strings.TrimSpace(req.Action)
		tgt := strings.TrimSpace(req.Target)
		if act == "" || tgt == "" {
			writeErr(w, r, http.StatusBadRequest, "INVALID_GUARD_REQUEST", "guard operation requires non-empty action and target")
			return
		}
		if req.AmountCents < 0 || req.MaxAutoCents < 0 {
			writeErr(w, r, http.StatusBadRequest, "INVALID_GUARD_BOUNDS", "amount_cents and max_auto_cents must be non-negative")
			return
		}
		upstreamPath = "/api/v1/guard"
		forwardPayload = map[string]any{
			"workflow_id":    wf,
			"action":         act,
			"target":         tgt,
			"amount_cents":   req.AmountCents,
			"max_auto_cents": req.MaxAutoCents,
		}
		if ap := strings.TrimSpace(req.ApprovalID); ap != "" {
			forwardPayload["approval_id"] = ap
		}
	case "steps":
		mode := strings.ToLower(strings.TrimSpace(req.Mode))
		stepKey := strings.TrimSpace(req.StepKey)
		if mode != "begin" && mode != "complete" {
			writeErr(w, r, http.StatusBadRequest, "INVALID_STEPS_MODE", "steps mode must be begin or complete")
			return
		}
		if stepKey == "" || len(stepKey) > 200 {
			writeErr(w, r, http.StatusBadRequest, "INVALID_STEP_KEY", "step_key must be 1..200 characters")
			return
		}
		upstreamPath = "/api/v1/steps"
		forwardPayload = map[string]any{
			"mode":        mode,
			"workflow_id": wf,
			"step_key":    stepKey,
		}
		if mode == "complete" && len(bytes.TrimSpace(req.Result)) > 0 {
			if !json.Valid(req.Result) {
				writeErr(w, r, http.StatusBadRequest, "INVALID_STEP_RESULT", "steps result must be valid JSON")
				return
			}
			forwardPayload["result"] = json.RawMessage(req.Result)
		}
	default:
		writeErr(w, r, http.StatusBadRequest, "INVALID_OPERATION", "operation must be guard or steps")
		return
	}

	bodyBytes, err := json.Marshal(forwardPayload)
	if err != nil {
		writeErr(w, r, http.StatusInternalServerError, "MARSHAL_ERROR", "failed to encode guardrail request")
		return
	}

	baseURL := strings.TrimRight(strings.TrimSpace(s.lilightBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultLiLightBaseURL
	}
	targetURL := baseURL + upstreamPath

	ctx, cancel := context.WithTimeout(r.Context(), liLightTimeout)
	defer cancel()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		writeErr(w, r, http.StatusBadGateway, "UPSTREAM_REQUEST_ERROR", "failed to construct LiLight upstream request")
		return
	}
	upReq.Header.Set("Authorization", "Bearer "+apiKey)
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json")
	upReq.Header.Set("User-Agent", "AgentTrust-Guardrail-Proxy/"+config.ScannerVersion)

	client := s.lilightHTTP
	if client == nil {
		client = newLiLightHTTPClient()
	}

	resp, err := client.Do(upReq)
	if err != nil {
		msg := scrubLiLightSecret(err.Error(), apiKey)
		writeErr(w, r, http.StatusBadGateway, "LILIGHT_UPSTREAM_UNREACHABLE", "LiLight upstream request failed: "+msg)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		writeErr(w, r, http.StatusBadGateway, "LILIGHT_REDIRECT_BLOCKED", fmt.Sprintf("LiLight upstream attempted unexpected redirect (%d)", resp.StatusCode))
		return
	}

	rawResp, readErr := io.ReadAll(io.LimitReader(resp.Body, maxLiLightResponseBody))
	if readErr != nil {
		writeErr(w, r, http.StatusBadGateway, "LILIGHT_READ_FAILED", "failed reading LiLight upstream response")
		return
	}
	cleanText := scrubLiLightSecret(string(rawResp), apiKey)

	var parsed map[string]any
	if err := json.Unmarshal([]byte(cleanText), &parsed); err != nil {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			writeErr(w, r, http.StatusBadGateway, "LILIGHT_INVALID_JSON", "LiLight upstream returned non-JSON payload")
			return
		}
		writeErr(w, r, mapLiLightErrorStatus(resp.StatusCode), mapLiLightErrorCode(resp.StatusCode), trimSnippet(cleanText, resp.StatusCode))
		return
	}
	sanitizeMapStrings(parsed, apiKey)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errMsg := extractUpstreamMessage(parsed, resp.StatusCode)
		writeJSON(w, mapLiLightErrorStatus(resp.StatusCode), map[string]any{
			"error": map[string]any{
				"code":            mapLiLightErrorCode(resp.StatusCode),
				"message":         errMsg,
				"request_id":      requestID(r),
				"upstream_status": resp.StatusCode,
			},
			"lilight": parsed,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"operation":       op,
		"key_mode":        keyMode,
		"upstream_status": resp.StatusCode,
		"lilight":         parsed,
	})
}

func scrubLiLightSecret(s, apiKey string) string {
	out := s
	if apiKey != "" {
		out = strings.ReplaceAll(out, apiKey, "[REDACTED]")
	}
	return security.RedactText(out)
}

func sanitizeMapStrings(m map[string]any, apiKey string) {
	for k, v := range m {
		switch typed := v.(type) {
		case string:
			m[k] = scrubLiLightSecret(typed, apiKey)
		case map[string]any:
			sanitizeMapStrings(typed, apiKey)
		case []any:
			sanitizeSliceStrings(typed, apiKey)
		}
	}
}

func sanitizeSliceStrings(items []any, apiKey string) {
	for i, v := range items {
		switch typed := v.(type) {
		case string:
			items[i] = scrubLiLightSecret(typed, apiKey)
		case map[string]any:
			sanitizeMapStrings(typed, apiKey)
		case []any:
			sanitizeSliceStrings(typed, apiKey)
		}
	}
}

func mapLiLightErrorStatus(upstreamStatus int) int {
	switch upstreamStatus {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusTooManyRequests:
		return upstreamStatus
	default:
		if upstreamStatus >= 500 {
			return http.StatusBadGateway
		}
		return http.StatusBadGateway
	}
}

func mapLiLightErrorCode(upstreamStatus int) string {
	switch upstreamStatus {
	case http.StatusUnauthorized:
		return "LILIGHT_UNAUTHORIZED"
	case http.StatusForbidden:
		return "LILIGHT_FORBIDDEN"
	case http.StatusConflict:
		return "LILIGHT_STEP_CONFLICT"
	case http.StatusTooManyRequests:
		return "LILIGHT_RATE_LIMITED"
	case http.StatusBadRequest:
		return "LILIGHT_BAD_REQUEST"
	default:
		return "LILIGHT_UPSTREAM_ERROR"
	}
}

func extractUpstreamMessage(parsed map[string]any, status int) string {
	for _, key := range []string{"error", "message", "detail", "reason"} {
		if v, ok := parsed[key]; ok {
			switch typed := v.(type) {
			case string:
				if strings.TrimSpace(typed) != "" {
					return typed
				}
			case map[string]any:
				if msg := extractUpstreamMessage(typed, status); msg != "" {
					return msg
				}
			}
		}
	}
	return fmt.Sprintf("LiLight rejected request with HTTP %d", status)
}

func trimSnippet(text string, status int) string {
	t := strings.TrimSpace(text)
	if t == "" {
		return fmt.Sprintf("LiLight rejected request with HTTP %d", status)
	}
	if len(t) > 200 {
		return t[:200]
	}
	return t
}
