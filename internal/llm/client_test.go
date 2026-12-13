package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenttrust/agenttrust/internal/config"
)

func TestClient_RoundRobinAndFailoverRotation(t *testing.T) {
	var sawAuth []string
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		sawAuth = append(sawAuth, auth)
		n := calls.Add(1)
		if strings.HasSuffix(r.URL.Path, "/models") {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": "custom-local-model-v1"}}})
			return
		}
		// Simulate first key rate-limited on attempt 1, second key succeeds cleanly.
		if n == 1 || auth == "Bearer k_rate_limited" {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"content": "ok-rotated"}},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(config.Config{
		LLMProvider: "openai_compatible",
		LLMBaseURL:  srv.URL,
		LLMAPIKeys:  []string{"k_rate_limited", "k_good_2"},
		LLMTimeout:  5 * time.Second,
	})

	// Empty LLMModel triggers dynamic /models discovery without hardcoding any model name.
	res, err := c.Explain(context.Background(), "", "sys", "hello", 64)
	if err != nil {
		t.Fatalf("expected failover rotation to succeed, got %v", err)
	}
	if res.Answer != "ok-rotated" || res.Model != "custom-local-model-v1" || res.KeyIndexUsed != 1 {
		t.Fatalf("unexpected explain result: %+v", res)
	}
}

func TestClient_GeminiNativeHeaderAndKeyRedaction(t *testing.T) {
	secret := "AQ.TestSecretKeyDoNotLeak123456789"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-goog-api-key") != secret {
			http.Error(w, "bad key "+secret, http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/models") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{
					{"name": "models/text-embedding-004", "supportedGenerationMethods": []string{"embedContent"}},
					{"name": "models/gemini-custom-test", "supportedGenerationMethods": []string{"generateContent"}},
				},
			})
			return
		}
		if !strings.Contains(r.URL.Path, "/models/gemini-custom-test:generateContent") {
			t.Fatalf("unexpected gemini path: %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{"content": map[string]any{"parts": []map[string]string{{"text": "gemini-ok"}}}},
			},
		})
	}))
	defer srv.Close()

	c := NewClient(config.Config{
		LLMProvider: "gemini",
		LLMBaseURL:  srv.URL,
		LLMAPIKeys:  []string{secret},
		LLMTimeout:  5 * time.Second,
	})

	conn := c.TestConnection(context.Background())
	if !conn.OK || conn.ActiveModel != "gemini-custom-test" {
		t.Fatalf("expected gemini model discovery skipping embedding, got %+v", conn)
	}
	res, err := c.Explain(context.Background(), "", "sys", "hi", 32)
	if err != nil || res.Answer != "gemini-ok" {
		t.Fatalf("unexpected gemini explain: %v %+v", err, res)
	}

	// Verify key is always redacted if endpoint rejects every key.
	cBad := NewClient(config.Config{
		LLMProvider: "gemini",
		LLMBaseURL:  srv.URL,
		LLMAPIKeys:  []string{"AQ.WrongKey99999999999999999999"},
		LLMTimeout:  5 * time.Second,
	})
	_, err = cBad.Explain(context.Background(), "gemini-custom-test", "sys", "hi", 32)
	if err == nil || strings.Contains(err.Error(), "WrongKey") {
		t.Fatalf("expected redacted error on auth failure, got %v", err)
	}
}

func TestClient_RejectsMalformedGeminiModelAndInvalidBaseURL(t *testing.T) {
	cBadURL := NewClient(config.Config{
		LLMProvider: "gemini",
		LLMBaseURL:  "javascript:alert(1)",
		LLMAPIKeys:  []string{"AQ.TestKey123456"},
	})
	if cBadURL.Status().Configured {
		t.Fatalf("expected non-http baseURL to be rejected cleanly, got %+v", cBadURL.Status())
	}

	c := NewClient(config.Config{
		LLMProvider: "gemini",
		LLMBaseURL:  "https://generativelanguage.googleapis.com/v1beta",
		LLMAPIKeys:  []string{"AQ.TestKey123456"},
		LLMTimeout:  2 * time.Second,
	})
	for _, badModel := range []string{"../other", "gemini?alt=media", "gemini#frag", `gemini\bad`} {
		_, err := c.Explain(context.Background(), badModel, "sys", "hi", 32)
		if err == nil || !strings.Contains(err.Error(), "invalid Gemini model identifier") {
			t.Fatalf("expected malformed Gemini model %q to be rejected, got %v", badModel, err)
		}
	}
}
