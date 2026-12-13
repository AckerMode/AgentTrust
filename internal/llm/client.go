package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
	"github.com/agenttrust/agenttrust/internal/security"
)

const defaultGeminiBase = "https://generativelanguage.googleapis.com/v1beta"

// Status describes safe, non-secret metadata for env-configured LLM support.
type Status struct {
	Configured bool   `json:"configured"`
	Provider   string `json:"provider"`
	BaseURL    string `json:"base_url"`
	Model      string `json:"model"`
	KeyCount   int    `json:"key_count"`
}

// ConnectionResult describes dynamic model discovery results.
type ConnectionResult struct {
	OK          bool     `json:"ok"`
	Provider    string   `json:"provider"`
	BaseURL     string   `json:"base_url"`
	ActiveModel string   `json:"active_model,omitempty"`
	Models      []string `json:"models"`
	KeyCount    int      `json:"key_count"`
	KeyIndex    int      `json:"key_index_used"`
	Message     string   `json:"message"`
}

// ExplainResult captures an assistant explanation alongside provider telemetry.
type ExplainResult struct {
	Answer       string `json:"answer"`
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	KeyIndexUsed int    `json:"key_index_used"`
}

// Client calls either a Google Gemini or OpenAI-compatible endpoint with round-robin
// and automatic failover rotation across zero, one, or multiple configured API keys.
type Client struct {
	provider string
	baseURL  string
	model    string
	keys     []string
	http     *http.Client
	cursor   atomic.Uint64
}

// NewClient constructs a multi-key rotating LLM client from validated config.
func NewClient(cfg config.Config) *Client {
	provider, baseURL := resolveProviderAndBase(cfg.LLMProvider, cfg.LLMBaseURL, cfg.LLMAPIKeys)
	timeout := cfg.LLMTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &Client{
		provider: provider,
		baseURL:  strings.TrimRight(baseURL, "/"),
		model:    strings.TrimSpace(cfg.LLMModel),
		keys:     append([]string(nil), cfg.LLMAPIKeys...),
		http:     &http.Client{Timeout: timeout},
	}
}

func resolveProviderAndBase(prov, base string, keys []string) (string, string) {
	p := strings.ToLower(strings.TrimSpace(prov))
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	if b == "" && len(keys) > 0 {
		k := keys[0]
		switch {
		case strings.HasPrefix(k, "AQ.") || strings.HasPrefix(k, "AIza"):
			b = defaultGeminiBase
		case strings.HasPrefix(k, "sk-or-"):
			b = "https://openrouter.ai/api/v1"
		case strings.HasPrefix(k, "sk-"):
			b = "https://api.openai.com/v1"
		}
	}
	if b != "" {
		if u, err := url.Parse(b); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			b = ""
		}
	}
	if p == "" || p == "auto" {
		if strings.Contains(strings.ToLower(b), "generativelanguage.googleapis.com") && !strings.Contains(strings.ToLower(b), "/openai") {
			p = "gemini"
		} else {
			p = "openai_compatible"
		}
	}
	return p, b
}

// Status returns non-secret provider readiness info (never exposes raw API keys).
func (c *Client) Status() Status {
	return Status{
		Configured: c.baseURL != "",
		Provider:   c.provider,
		BaseURL:    c.baseURL,
		Model:      c.model,
		KeyCount:   len(c.keys),
	}
}

// TestConnection queries available models using key rotation and verifies connectivity.
func (c *Client) TestConnection(ctx context.Context) ConnectionResult {
	if c.baseURL == "" {
		return ConnectionResult{OK: false, Provider: c.provider, Message: "No .env LLM endpoint or API key configured"}
	}
	models, keyIdx, err := c.listModels(ctx)
	if err != nil {
		return ConnectionResult{
			OK:       false,
			Provider: c.provider,
			BaseURL:  c.baseURL,
			KeyCount: len(c.keys),
			Message:  c.sanitizeErr(err.Error()),
		}
	}
	active := c.model
	if active == "" {
		active = pickDefaultModel(c.provider, models)
	}
	return ConnectionResult{
		OK:          true,
		Provider:    c.provider,
		BaseURL:     c.baseURL,
		ActiveModel: active,
		Models:      models,
		KeyCount:    len(c.keys),
		KeyIndex:    keyIdx,
		Message:     fmt.Sprintf("Connected to %s (%d models available, %d key(s) configured)", c.provider, len(models), len(c.keys)),
	}
}

// Explain sends a bounded non-streaming prompt with automatic key rotation and model auto-discovery.
func (c *Client) Explain(ctx context.Context, modelOverride, systemPrompt, userPrompt string, maxTokens int) (ExplainResult, error) {
	if c.baseURL == "" {
		return ExplainResult{}, errors.New("no .env LLM endpoint configured")
	}
	if maxTokens <= 0 {
		maxTokens = 700
	}
	mdl := strings.TrimSpace(modelOverride)
	if mdl == "" {
		mdl = c.model
	}
	if mdl == "" {
		models, _, err := c.listModels(ctx)
		if err != nil {
			return ExplainResult{}, fmt.Errorf("auto-discovering model failed: %s", c.sanitizeErr(err.Error()))
		}
		mdl = pickDefaultModel(c.provider, models)
		if mdl == "" {
			return ExplainResult{}, errors.New("endpoint returned no usable generation models")
		}
	}

	var answer string
	keyIdx, err := c.doWithRotation(ctx, func(apiKey string) (int, string, error) {
		if c.provider == "gemini" {
			return c.callGeminiGenerate(ctx, apiKey, mdl, systemPrompt, userPrompt, maxTokens, &answer)
		}
		return c.callOpenAIChat(ctx, apiKey, mdl, systemPrompt, userPrompt, maxTokens, &answer)
	})
	if err != nil {
		return ExplainResult{}, errors.New(c.sanitizeErr(err.Error()))
	}
	return ExplainResult{
		Answer:       answer,
		Provider:     c.provider,
		Model:        mdl,
		KeyIndexUsed: keyIdx,
	}, nil
}

func (c *Client) doWithRotation(ctx context.Context, fn func(apiKey string) (httpStatus int, errBody string, err error)) (int, error) {
	if len(c.keys) == 0 {
		if c.provider == "gemini" {
			return -1, errors.New("gemini requires at least one API key in AGENTTRUST_LLM_API_KEYS")
		}
		status, errBody, err := fn("")
		if err != nil {
			return -1, err
		}
		if status < 200 || status >= 300 {
			return -1, fmt.Errorf("endpoint returned HTTP %d: %s", status, errBody)
		}
		return -1, nil
	}

	n := len(c.keys)
	start := int(c.cursor.Add(1)-1) % n
	var lastErr error
	for attempt := 0; attempt < n; attempt++ {
		if ctx.Err() != nil {
			return -1, ctx.Err()
		}
		idx := (start + attempt) % n
		status, errBody, err := fn(c.keys[idx])
		if err == nil && status >= 200 && status < 300 {
			return idx, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("key #%d failed with HTTP %d: %s", idx+1, status, errBody)
		}
		if err == nil && !isRotatableHTTPStatus(status) {
			break
		}
	}
	return -1, lastErr
}

func isRotatableHTTPStatus(status int) bool {
	return status == http.StatusUnauthorized ||
		status == http.StatusPaymentRequired ||
		status == http.StatusForbidden ||
		status == http.StatusTooManyRequests ||
		status >= 500
}

func (c *Client) listModels(ctx context.Context) ([]string, int, error) {
	var models []string
	idx, err := c.doWithRotation(ctx, func(apiKey string) (int, string, error) {
		reqURL := c.baseURL + "/models"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
		if err != nil {
			return 0, "", err
		}
		if apiKey != "" {
			if c.provider == "gemini" {
				req.Header.Set("x-goog-api-key", apiKey)
			} else {
				req.Header.Set("Authorization", "Bearer "+apiKey)
			}
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return resp.StatusCode, compactBody(raw), nil
		}
		if c.provider == "gemini" {
			var gr struct {
				Models []struct {
					Name                       string   `json:"name"`
					SupportedGenerationMethods []string `json:"supportedGenerationMethods"`
				} `json:"models"`
			}
			if err := json.Unmarshal(raw, &gr); err != nil {
				return resp.StatusCode, "", fmt.Errorf("invalid gemini models payload: %w", err)
			}
			var out []string
			for _, m := range gr.Models {
				supportsGen := len(m.SupportedGenerationMethods) == 0
				for _, meth := range m.SupportedGenerationMethods {
					if meth == "generateContent" {
						supportsGen = true
						break
					}
				}
				if supportsGen && m.Name != "" {
					out = append(out, strings.TrimPrefix(m.Name, "models/"))
				}
			}
			models = out
			return resp.StatusCode, "", nil
		}
		var or struct {
			Data []struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if err := json.Unmarshal(raw, &or); err != nil {
			return resp.StatusCode, "", fmt.Errorf("invalid models payload: %w", err)
		}
		var out []string
		for _, m := range or.Data {
			if m.ID != "" {
				out = append(out, m.ID)
			}
		}
		models = out
		return resp.StatusCode, "", nil
	})
	return models, idx, err
}

func (c *Client) callOpenAIChat(ctx context.Context, apiKey, model, sysPrompt, userPrompt string, maxTokens int, answer *string) (int, string, error) {
	payload := map[string]any{
		"model":       model,
		"max_tokens":  maxTokens,
		"temperature": 0.2,
		"messages": []map[string]string{
			{"role": "system", "content": sysPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, compactBody(raw), nil
	}
	var res struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				Reasoning string `json:"reasoning"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return resp.StatusCode, "", fmt.Errorf("invalid chat response JSON: %w", err)
	}
	if len(res.Choices) == 0 {
		return resp.StatusCode, "", errors.New("model returned no choices")
	}
	txt := strings.TrimSpace(res.Choices[0].Message.Content)
	if txt == "" {
		txt = strings.TrimSpace(res.Choices[0].Message.Reasoning)
	}
	if txt == "" {
		return resp.StatusCode, "", errors.New("model returned empty response content")
	}
	*answer = txt
	return resp.StatusCode, "", nil
}

func (c *Client) callGeminiGenerate(ctx context.Context, apiKey, model, sysPrompt, userPrompt string, maxTokens int, answer *string) (int, string, error) {
	cleanModel := strings.TrimPrefix(strings.TrimSpace(model), "models/")
	if cleanModel == "" || strings.ContainsAny(cleanModel, "/\\?#") || strings.Contains(cleanModel, "..") {
		return 0, "", errors.New("invalid Gemini model identifier")
	}
	payload := map[string]any{
		"systemInstruction": map[string]any{
			"parts": []map[string]string{{"text": sysPrompt}},
		},
		"contents": []map[string]any{
			{"role": "user", "parts": []map[string]string{{"text": userPrompt}}},
		},
		"generationConfig": map[string]any{
			"temperature":     0.2,
			"maxOutputTokens": maxTokens,
		},
	}
	b, _ := json.Marshal(payload)
	reqURL := fmt.Sprintf("%s/models/%s:generateContent", c.baseURL, url.PathEscape(cleanModel))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(b))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("x-goog-api-key", apiKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, compactBody(raw), nil
	}
	var gr struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(raw, &gr); err != nil {
		return resp.StatusCode, "", fmt.Errorf("invalid gemini response JSON: %w", err)
	}
	if len(gr.Candidates) == 0 {
		return resp.StatusCode, "", errors.New("gemini returned no candidates")
	}
	var sb strings.Builder
	for _, p := range gr.Candidates[0].Content.Parts {
		sb.WriteString(p.Text)
	}
	txt := strings.TrimSpace(sb.String())
	if txt == "" {
		return resp.StatusCode, "", errors.New("gemini returned empty candidate text")
	}
	*answer = txt
	return resp.StatusCode, "", nil
}

func pickDefaultModel(provider string, models []string) string {
	if len(models) == 0 {
		return ""
	}
	for _, m := range models {
		lm := strings.ToLower(m)
		if provider == "gemini" {
			if strings.Contains(lm, "embed") || strings.Contains(lm, "tts") || strings.Contains(lm, "imagen") || strings.Contains(lm, "veo") || strings.Contains(lm, "robotics") || strings.Contains(lm, "audio") {
				continue
			}
			if strings.Contains(lm, "flash-lite") {
				return m
			}
		} else if !strings.Contains(lm, "embed") {
			return m
		}
	}
	return models[0]
}

func (c *Client) sanitizeErr(msg string) string {
	out := security.RedactText(msg)
	for _, k := range c.keys {
		if k != "" {
			out = strings.ReplaceAll(out, k, "[REDACTED]")
		}
	}
	return out
}

func compactBody(raw []byte) string {
	s := strings.TrimSpace(string(raw))
	if len(s) > 220 {
		s = s[:220]
	}
	return s
}
