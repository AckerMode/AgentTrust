package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// SecretMatch represents a redacted detection of a credential-like value.
type SecretMatch struct {
	PatternName string `json:"pattern_name"`
	Redacted    string `json:"redacted"`
	Fingerprint string `json:"fingerprint"`
	StartOffset int    `json:"start_offset"`
}

type secretPattern struct {
	name string
	re   *regexp.Regexp
}

var secretPatterns = []secretPattern{
	{"pem_private_key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PRIVATE )?PRIVATE KEY-----[\s\S]{10,999}?-----END [A-Z ]+-----`)},
	{"openai_key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|ant-)?[A-Za-z0-9_-]{20,}\b`)},
	{"openrouter_key", regexp.MustCompile(`\bsk-or-v1-[A-Za-z0-9]{20,}\b`)},
	{"otari_key", regexp.MustCompile(`\botk_(?:v1_eu_)?[A-Za-z0-9_-]{16,}\b`)},
	{"lilight_key", regexp.MustCompile(`\bll_(?:live|test)_[A-Za-z0-9_-]{12,}\b`)},
	{"google_api_key", regexp.MustCompile(`\b(?:AIza[0-9A-Za-z_-]{30,}|AQ\.[0-9A-Za-z_-]{20,})\b`)},
	{"github_token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b`)},
	{"aws_access_key", regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{"slack_token", regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{16,}\b`)},
	{"bearer_token", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b`)},
	{"jwt_token", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{"kv_secret", regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|private[_-]?key)\s*[:=]\s*["']?([A-Za-z0-9._~+/=-]{12,})["']?`)},
}

// ScanAndRedact detects credential-like values and returns redacted text + fingerprints.
// Raw secret values are never returned in matches or redacted output.
func ScanAndRedact(input string) (string, []SecretMatch) {
	if input == "" {
		return "", nil
	}
	redacted := input
	var matches []SecretMatch
	seenFP := make(map[string]struct{})

	for _, pat := range secretPatterns {
		locs := pat.re.FindAllStringSubmatchIndex(input, -1)
		for _, loc := range locs {
			raw := input[loc[0]:loc[1]]
			secretPart := raw
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 {
				secretPart = input[loc[2]:loc[3]]
			}
			if isBenignPlaceholder(secretPart) {
				continue
			}
			fp := fingerprint(secretPart)
			masked := maskSecret(secretPart)
			if _, dup := seenFP[pat.name+":"+fp]; !dup {
				seenFP[pat.name+":"+fp] = struct{}{}
				matches = append(matches, SecretMatch{
					PatternName: pat.name,
					Redacted:    masked,
					Fingerprint: fp,
					StartOffset: loc[0],
				})
			}
			redacted = strings.ReplaceAll(redacted, secretPart, masked)
		}
	}
	return redacted, matches
}

// RedactText returns input with all credential-like substrings masked.
func RedactText(input string) string {
	out, _ := ScanAndRedact(input)
	return out
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return "[REDACTED]"
	}
	return s[:4] + "..." + s[len(s)-4:] + " [REDACTED]"
}

func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func isBenignPlaceholder(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "example") ||
		strings.Contains(lower, "placeholder") ||
		strings.Contains(lower, "your_key") ||
		strings.Contains(lower, "your-api-key") ||
		strings.Contains(lower, "redacted") ||
		strings.HasPrefix(s, "<")
}

// GenerateLocalToken creates a per-instance random hex token for local API CSRF/Origin protection.
func GenerateLocalToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ValidateHostHeader checks that Host matches loopback/localhost, explicit allowedHosts, or allowNonLoopback.
func ValidateHostHeader(r *http.Request, allowNonLoopback bool, allowedHosts []string) bool {
	host := r.Host
	if host == "" {
		return false
	}
	h := host
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		h = parsedHost
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if len(allowedHosts) > 0 {
		for _, ah := range allowedHosts {
			clean := strings.TrimSpace(ah)
			if strings.EqualFold(clean, host) || strings.EqualFold(clean, h) {
				return true
			}
		}
		return false
	}
	return allowNonLoopback
}

// IsAllowedOrigin reports whether origin matches loopback dev or an explicit allowedOrigins entry.
func IsAllowedOrigin(origin string, allowedOrigins []string) bool {
	o := strings.TrimRight(strings.TrimSpace(origin), "/")
	if o == "" {
		return false
	}
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	oh, _, _ := net.SplitHostPort(u.Host)
	if oh == "" {
		oh = u.Host
	}
	if isLoopbackName(oh) {
		return true
	}
	for _, allowed := range allowedOrigins {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(allowed), "/"), o) {
			return true
		}
	}
	return false
}

// ValidateSameOrigin checks Origin for state-changing requests (same host, loopback dev, or explicit allowedOrigins).
func ValidateSameOrigin(r *http.Request, allowedOrigins []string) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true // non-browser CLI/Go clients without Origin rely on token/Host checks
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	reqHost := r.Host
	if u.Host == reqHost {
		return true
	}
	if IsAllowedOrigin(origin, allowedOrigins) {
		return true
	}
	// Allow Vite dev server on localhost/127.0.0.1 during local development when Host matches loopback.
	oh, _, _ := net.SplitHostPort(u.Host)
	if oh == "" {
		oh = u.Host
	}
	rh, _, _ := net.SplitHostPort(reqHost)
	if rh == "" {
		rh = reqHost
	}
	return isLoopbackName(oh) && isLoopbackName(rh)
}

func isLoopbackName(h string) bool {
	h = strings.Trim(strings.ToLower(h), "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// ConstantTimeTokenMatch verifies provided against expected in constant time.
func ConstantTimeTokenMatch(provided, expected string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// SignAuthToken produces a stateless HMAC-SHA256 session token bound to instance secret & configured password.
func SignAuthToken(instanceSecret, password string) string {
	mac := hmac.New(sha256.New, []byte(instanceSecret+":"+password))
	mac.Write([]byte("agenttrust-auth-v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAuthToken validates an HMAC-signed access token in constant time.
func VerifyAuthToken(instanceSecret, password, token string) bool {
	if password == "" {
		return true
	}
	expected := SignAuthToken(instanceSecret, password)
	return ConstantTimeTokenMatch(strings.TrimSpace(token), expected)
}

// StripSensitiveHeaders clones headers without Authorization, Cookie, Set-Cookie, or X-API-Key.
func StripSensitiveHeaders(h http.Header) http.Header {
	out := make(http.Header, len(h))
	for k, vals := range h {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "cookie" || lk == "set-cookie" || lk == "x-api-key" || lk == "proxy-authorization" {
			continue
		}
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// ClientIP extracts the caller IP for rate limiting. When trustProxy is true (behind a
// single trusted reverse proxy such as Render), it uses the rightmost valid IP in X-Forwarded-For
// (appended by the proxy, preventing left-side header spoofing) or X-Real-IP.
func ClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if ip := net.ParseIP(cand); ip != nil {
					return ip.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if ip := net.ParseIP(xri); ip != nil {
				return ip.String()
			}
		}
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
