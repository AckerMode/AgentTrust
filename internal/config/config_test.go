package config

import (
	"strings"
	"testing"
)

func TestLoad_PublicHostingEnvAndValidation(t *testing.T) {
	t.Chdir(t.TempDir())

	t.Setenv("AGENTTRUST_ENV", "release")
	t.Setenv("AGENTTRUST_LISTEN_ADDR", "0.0.0.0:8787")
	t.Setenv("AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN", "true")
	t.Setenv("AGENTTRUST_SCAN_ALLOW_LOOPBACK", "false")
	t.Setenv("AGENTTRUST_ALLOWED_HOSTS", "agenttrust-api.onrender.com, api.example")
	t.Setenv("AGENTTRUST_ALLOWED_ORIGINS", "https://agenttrust.vercel.app/, https://preview.example/")
	t.Setenv("AGENTTRUST_ACCESS_PASSWORD", "strong-secret-pass")
	t.Setenv("AGENTTRUST_PUBLIC_DEMO_MODE", "true")
	t.Setenv("AGENTTRUST_LILIGHT_API_KEY", "  ll_live_hosted_config_test_1234  ")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("expected valid release config, got err: %v", err)
	}
	if !cfg.PublicDemoMode || cfg.AccessPassword != "strong-secret-pass" {
		t.Fatalf("expected PublicDemoMode=true and AccessPassword set, got %+v", cfg)
	}
	if cfg.LiLightAPIKey != "ll_live_hosted_config_test_1234" {
		t.Fatalf("expected trimmed LiLightAPIKey, got %q", cfg.LiLightAPIKey)
	}
	if len(cfg.AllowedHosts) != 2 || cfg.AllowedHosts[0] != "agenttrust-api.onrender.com" {
		t.Fatalf("unexpected AllowedHosts: %+v", cfg.AllowedHosts)
	}
	if len(cfg.AllowedOrigins) != 2 || cfg.AllowedOrigins[0] != "https://agenttrust.vercel.app" {
		t.Fatalf("expected normalized AllowedOrigins without trailing slash, got %+v", cfg.AllowedOrigins)
	}

	// Release builds must reject loopback SSRF bypass.
	t.Setenv("AGENTTRUST_SCAN_ALLOW_LOOPBACK", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "AGENTTRUST_SCAN_ALLOW_LOOPBACK") {
		t.Fatalf("expected error for loopback enabled in release mode, got %v", err)
	}

	// Non-loopback listen must fail without AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN=true.
	t.Setenv("AGENTTRUST_SCAN_ALLOW_LOOPBACK", "false")
	t.Setenv("AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN", "false")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN") {
		t.Fatalf("expected error for non-loopback listen without flag, got %v", err)
	}
}
