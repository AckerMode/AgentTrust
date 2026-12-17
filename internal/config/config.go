package config

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const ScannerVersion = "0.3.0"

// Config holds validated runtime configuration for AgentTrust.
type Config struct {
	Env                    string
	ListenAddr             string
	DataDir                string
	LogLevel               string
	MaxConcurrentScans     int
	MaxConcurrentFetches   int
	MaxFetchesPerOrigin    int
	RuleWorkers            int
	HTTPTimeout            time.Duration
	TotalTimeout           time.Duration
	MaxResponseBytes       int64
	MaxRedirects           int
	MaxNetworksPerSite     int
	MaxAgentsPerNetwork    int
	MaxGraphEdges          int
	AllowLoopback          bool
	AllowNonLoopbackListen bool
	TrustProxy             bool
	AllowedHosts           []string
	AllowedOrigins         []string
	AccessPassword         string
	PublicDemoMode         bool
	StoreRawArtifacts      bool
	EnableMCP              bool
	MCPRateLimitPerMinute  int
	ProfileVersion         string
	OpenBrowser            bool
	OpenAgenticDir         string
	FrontendDistDir        string
	LLMProvider            string
	LLMBaseURL             string
	LLMModel               string
	LLMAPIKeys             []string
	LLMTimeout             time.Duration
	LiLightAPIKey          string
}

// Load reads optional .env in working directory and validates environment variables.
func Load() (Config, error) {
	loadDotEnv(".env")

	env := getStr("AGENTTRUST_ENV", "development")
	if env != "development" && env != "release" && env != "test" {
		return Config{}, fmt.Errorf("invalid AGENTTRUST_ENV %q: must be development, release, or test", env)
	}

	defaultDataDir := "./data"
	if env == "release" {
		if base, err := os.UserConfigDir(); err == nil && base != "" {
			defaultDataDir = filepath.Join(base, "AgentTrust", "data")
		}
	}

	cfg := Config{
		Env:                    env,
		ListenAddr:             getStr("AGENTTRUST_LISTEN_ADDR", "127.0.0.1:8787"),
		DataDir:                getStr("AGENTTRUST_DATA_DIR", defaultDataDir),
		LogLevel:               strings.ToLower(getStr("AGENTTRUST_LOG_LEVEL", "info")),
		MaxConcurrentScans:     getInt("AGENTTRUST_MAX_CONCURRENT_SCANS", 2),
		MaxConcurrentFetches:   getInt("AGENTTRUST_MAX_CONCURRENT_FETCHES", 4),
		MaxFetchesPerOrigin:    getInt("AGENTTRUST_MAX_CONCURRENT_FETCHES_PER_ORIGIN", 2),
		RuleWorkers:            getInt("AGENTTRUST_RULE_WORKERS", 4),
		HTTPTimeout:            time.Duration(getInt("AGENTTRUST_SCAN_HTTP_TIMEOUT_SECONDS", 8)) * time.Second,
		TotalTimeout:           time.Duration(getInt("AGENTTRUST_SCAN_TOTAL_TIMEOUT_SECONDS", 45)) * time.Second,
		MaxResponseBytes:       getInt64("AGENTTRUST_SCAN_MAX_RESPONSE_BYTES", 5242880),
		MaxRedirects:           getInt("AGENTTRUST_SCAN_MAX_REDIRECTS", 5),
		MaxNetworksPerSite:     getInt("AGENTTRUST_SCAN_MAX_NETWORKS_PER_SITE", 20),
		MaxAgentsPerNetwork:    getInt("AGENTTRUST_SCAN_MAX_AGENTS_PER_NETWORK", 500),
		MaxGraphEdges:          getInt("AGENTTRUST_SCAN_MAX_GRAPH_EDGES", 2000),
		AllowLoopback:          getBool("AGENTTRUST_SCAN_ALLOW_LOOPBACK", false),
		AllowNonLoopbackListen: getBool("AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN", false),
		TrustProxy:             getBool("AGENTTRUST_TRUST_PROXY", false),
		AllowedHosts:           parseCSVList(getStr("AGENTTRUST_ALLOWED_HOSTS", ""), false),
		AllowedOrigins:         normalizeOrigins(parseCSVList(getStr("AGENTTRUST_ALLOWED_ORIGINS", ""), false)),
		AccessPassword:         strings.TrimSpace(os.Getenv("AGENTTRUST_ACCESS_PASSWORD")),
		PublicDemoMode:         getBool("AGENTTRUST_PUBLIC_DEMO_MODE", false),
		StoreRawArtifacts:      getBool("AGENTTRUST_STORE_RAW_ARTIFACTS", false),
		EnableMCP:              getBool("AGENTTRUST_ENABLE_MCP", true),
		MCPRateLimitPerMinute:  getInt("AGENTTRUST_MCP_RATE_LIMIT_PER_MINUTE", 60),
		ProfileVersion:         getStr("AGENTTRUST_PROFILE_VERSION", "0.3"),
		OpenBrowser:            getBool("AGENTTRUST_OPEN_BROWSER", false),
		OpenAgenticDir:         getStr("AGENTTRUST_OPEN_AGENTIC_DIR", "./open-agentic"),
		FrontendDistDir:        getStr("AGENTTRUST_FRONTEND_DIST_DIR", "./frontend/dist"),
		LLMProvider:            strings.ToLower(getStr("AGENTTRUST_LLM_PROVIDER", "auto")),
		LLMBaseURL:             strings.TrimRight(getStr("AGENTTRUST_LLM_BASE_URL", ""), "/"),
		LLMModel:               getStr("AGENTTRUST_LLM_MODEL", ""),
		LLMAPIKeys:             parseCSVList(getStr("AGENTTRUST_LLM_API_KEYS", getStr("AGENTTRUST_LLM_API_KEY", "")), true),
		LLMTimeout:             time.Duration(getInt("AGENTTRUST_LLM_TIMEOUT_SECONDS", 60)) * time.Second,
		LiLightAPIKey:          strings.TrimSpace(getStr("AGENTTRUST_LILIGHT_API_KEY", getStr("LILIGHT_API_KEY", ""))),
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces PRD security and resource invariants.
func (c Config) Validate() error {
	if c.Env == "release" && c.AllowLoopback {
		return errors.New("AGENTTRUST_SCAN_ALLOW_LOOPBACK cannot be enabled in release builds")
	}
	if c.ProfileVersion != "0.2" && c.ProfileVersion != "0.3" {
		return fmt.Errorf("unsupported AGENTTRUST_PROFILE_VERSION %q: supported versions are 0.2 and 0.3", c.ProfileVersion)
	}
	host, _, err := net.SplitHostPort(c.ListenAddr)
	if err != nil {
		return fmt.Errorf("invalid AGENTTRUST_LISTEN_ADDR %q: %w", c.ListenAddr, err)
	}
	if !c.AllowNonLoopbackListen && !isLoopbackHost(host) {
		return fmt.Errorf("refusing non-loopback listen address %q without AGENTTRUST_ALLOW_NON_LOOPBACK_LISTEN=true", c.ListenAddr)
	}
	if c.MaxConcurrentScans < 1 || c.MaxConcurrentScans > 16 {
		return fmt.Errorf("AGENTTRUST_MAX_CONCURRENT_SCANS out of range [1,16]: %d", c.MaxConcurrentScans)
	}
	if c.MaxConcurrentFetches < 1 || c.MaxConcurrentFetches > 32 {
		return fmt.Errorf("AGENTTRUST_MAX_CONCURRENT_FETCHES out of range [1,32]: %d", c.MaxConcurrentFetches)
	}
	if c.HTTPTimeout <= 0 || c.TotalTimeout <= 0 || c.HTTPTimeout > c.TotalTimeout {
		return errors.New("scan timeouts must be positive and HTTP timeout <= total timeout")
	}
	if c.MaxResponseBytes < 1024 || c.MaxResponseBytes > 50*1024*1024 {
		return fmt.Errorf("AGENTTRUST_SCAN_MAX_RESPONSE_BYTES out of bounds: %d", c.MaxResponseBytes)
	}
	if c.MaxRedirects < 0 || c.MaxRedirects > 10 {
		return fmt.Errorf("AGENTTRUST_SCAN_MAX_REDIRECTS out of range [0,10]: %d", c.MaxRedirects)
	}
	if c.MaxAgentsPerNetwork < 1 || c.MaxGraphEdges < 1 {
		return errors.New("network/graph limits must be positive")
	}
	if c.LLMProvider != "" && c.LLMProvider != "auto" && c.LLMProvider != "openai_compatible" && c.LLMProvider != "gemini" {
		return fmt.Errorf("invalid AGENTTRUST_LLM_PROVIDER %q: must be auto, openai_compatible, or gemini", c.LLMProvider)
	}
	if c.LLMTimeout <= 0 {
		return errors.New("AGENTTRUST_LLM_TIMEOUT_SECONDS must be positive")
	}
	return nil
}

func parseCSVList(raw string, skipDemo bool) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})
	seen := make(map[string]struct{}, len(fields))
	var out []string
	for _, f := range fields {
		k := strings.TrimSpace(f)
		if k == "" || (skipDemo && k == "demo") {
			continue
		}
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out
}

func normalizeOrigins(origins []string) []string {
	out := make([]string, 0, len(origins))
	for _, o := range origins {
		out = append(out, strings.TrimRight(o, "/"))
	}
	return out
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
}

func getStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func getInt(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

func getInt64(key string, def int64) int64 {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return def
	}
	return n
}

func getBool(key string, def bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}
