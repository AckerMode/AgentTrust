package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
	"github.com/agenttrust/agenttrust/internal/security"
	"golang.org/x/net/idna"
)

// Resolver abstracts DNS lookup for deterministic unit/security testing (e.g. DNS rebinding).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Options configures a fetch request.
type Options struct {
	AllowLoopback     bool
	AllowInsecureHTTP bool
	MaxRedirects      int
	MaxBytes          int64
	Timeout           time.Duration
	OriginHeader      string
	UserAgent         string
}

// Result holds the validated response, digest, headers, and redirect telemetry.
type Result struct {
	SourceURL           string
	FinalURL            string
	FinalOrigin         string
	HTTPStatus          int
	ContentType         string
	ContentLength       int64
	ByteLength          int64
	SHA256              string
	Body                []byte
	CORSStatus          string
	CORSHeaders         map[string]string
	ETag                string
	LastModified        string
	RedirectChain       []string
	CrossOriginRedirect bool
	TLSInfo             *model.TLSInfo
	DurationMs          int64
}

// FetchError classifies fetch failures per PRD Section 4.4.
type FetchError struct {
	Code    model.ErrorCode
	Message string
	Cause   error
}

func (e *FetchError) Error() string { return e.Message }
func (e *FetchError) Unwrap() error { return e.Cause }

// Client performs SSRF-resistant, concurrency-bounded HTTP fetches.
type Client struct {
	resolver  Resolver
	globalSem chan struct{}
	mu        sync.Mutex
	originSem map[string]chan struct{}
	maxPerOri int
}

// NewClient creates a fetch client with global and per-origin concurrency limits.
func NewClient(maxGlobal, maxPerOrigin int, resolver Resolver) *Client {
	if maxGlobal < 1 {
		maxGlobal = 4
	}
	if maxPerOrigin < 1 {
		maxPerOrigin = 2
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &Client{
		resolver:  resolver,
		globalSem: make(chan struct{}, maxGlobal),
		originSem: make(map[string]chan struct{}),
		maxPerOri: maxPerOrigin,
	}
}

// ValidateTargetURL checks scheme, credentials, IDNA host, and port syntax without resolving DNS.
func ValidateTargetURL(raw string, allowInsecureHTTP, allowLoopback bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: "target URL is empty"}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: fmt.Sprintf("malformed URL: %v", err), Cause: err}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, &FetchError{Code: model.ErrUnsupportedScheme, Message: fmt.Sprintf("unsupported URL scheme %q: only https (and http when explicitly permitted) are allowed", u.Scheme)}
	}
	if u.User != nil {
		return nil, &FetchError{Code: model.ErrUnsafeTarget, Message: "URLs containing embedded username or password credentials are rejected"}
	}
	host := u.Hostname()
	if host == "" {
		return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: "URL must include a hostname"}
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: fmt.Sprintf("invalid port %q", port)}
		}
	}
	asciiHost, err := idna.Lookup.ToASCII(host)
	if err != nil || asciiHost == "" {
		return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: fmt.Sprintf("malformed internationalized domain name %q", host), Cause: err}
	}
	if strings.EqualFold(asciiHost, "metadata.google.internal") || strings.EqualFold(asciiHost, "metadata") {
		return nil, &FetchError{Code: model.ErrUnsafeTarget, Message: fmt.Sprintf("blocked metadata hostname %q", asciiHost)}
	}
	isLoopHost := strings.EqualFold(asciiHost, "localhost") || isLoopbackLiteral(asciiHost)
	if scheme == "http" && !allowInsecureHTTP && !(allowLoopback && isLoopHost) {
		return nil, &FetchError{Code: model.ErrUnsupportedScheme, Message: "HTTP scheme requires explicit insecure-HTTP or development loopback permission; HTTPS is required by default"}
	}
	u.Scheme = scheme
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(asciiHost, p)
	} else {
		u.Host = asciiHost
	}
	return u, nil
}

// ResolveAndValidate resolves host and rejects any answer containing a blocked IP range.
func ResolveAndValidate(ctx context.Context, r Resolver, host string, allowLoopback bool) ([]netip.Addr, error) {
	if r == nil {
		r = net.DefaultResolver
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip = ip.Unmap()
		if reason := ClassifyBlockedIP(ip, allowLoopback); reason != "" {
			return nil, &FetchError{Code: model.ErrUnsafeTarget, Message: fmt.Sprintf("blocked IP address %s: %s", ip, reason)}
		}
		return []netip.Addr{ip}, nil
	}
	ips, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, &FetchError{Code: model.ErrDNSFailure, Message: fmt.Sprintf("DNS lookup failed for %q: %v", host, err), Cause: err}
	}
	validated := make([]netip.Addr, 0, len(ips))
	for _, raw := range ips {
		ip := raw.Unmap()
		if reason := ClassifyBlockedIP(ip, allowLoopback); reason != "" {
			return nil, &FetchError{Code: model.ErrUnsafeTarget, Message: fmt.Sprintf("DNS for %q resolved to blocked address %s (%s)", host, ip, reason)}
		}
		validated = append(validated, ip)
	}
	return validated, nil
}

// ClassifyBlockedIP returns a non-empty reason if ip must be blocked for SSRF safety.
func ClassifyBlockedIP(addr netip.Addr, allowLoopback bool) string {
	ip := addr.Unmap()
	if !ip.IsValid() {
		return "invalid IP"
	}
	if ip.IsLoopback() {
		if allowLoopback {
			return ""
		}
		return "loopback address"
	}
	if ip.IsUnspecified() {
		return "unspecified address"
	}
	if ip.IsMulticast() {
		return "multicast address"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "link-local / cloud metadata range"
	}
	if ip.IsPrivate() {
		return "private network range"
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(ip) {
			return "reserved / CGNAT / metadata range"
		}
	}
	return ""
}

var extraBlockedPrefixes = mustPrefixes(
	"0.0.0.0/8",
	"100.64.0.0/10",      // CGNAT RFC 6598
	"169.254.0.0/16",     // Link-local & cloud metadata
	"192.0.0.0/24",       // IETF protocol assignments
	"192.0.2.0/24",       // TEST-NET-1
	"198.18.0.0/15",      // Benchmarking
	"198.51.100.0/24",    // TEST-NET-2
	"203.0.113.0/24",     // TEST-NET-3
	"240.0.0.0/4",        // Reserved
	"255.255.255.255/32", // Broadcast
	"::/128",
	"64:ff9b::/96",      // NAT64
	"64:ff9b:1::/48",    // NAT64 local
	"100::/64",          // Discard-only
	"2001:db8::/32",     // Documentation
	"fc00::/7",          // IPv6 ULA
	"fe80::/10",         // IPv6 link-local
	"fd00:ec2::254/128", // AWS EC2 IPv6 metadata
)

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func isLoopbackLiteral(host string) bool {
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && ip.Unmap().IsLoopback()
}

// Get fetches a URL with SSRF pinning, hop-by-hop redirect validation, and strict size limits.
func (c *Client) Get(ctx context.Context, rawURL string, opts Options) (*Result, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 8 * time.Second
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 5 * 1024 * 1024
	}
	if opts.MaxRedirects < 0 {
		opts.MaxRedirects = 0
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "AgentTrust-Scanner/0.3 (+https://agenttrust.local)"
	}

	start := time.Now()
	currentURL := rawURL
	var redirectChain []string
	initialOrigin := ""
	crossOriginRedirect := false

	for hop := 0; hop <= opts.MaxRedirects; hop++ {
		parsed, err := ValidateTargetURL(currentURL, opts.AllowInsecureHTTP, opts.AllowLoopback)
		if err != nil {
			return nil, err
		}
		origin := parsed.Scheme + "://" + parsed.Host
		if hop == 0 {
			initialOrigin = origin
		} else if origin != initialOrigin {
			crossOriginRedirect = true
		}

		// Acquire global and per-origin concurrency slots.
		if err := c.acquire(ctx, origin); err != nil {
			return nil, &FetchError{Code: model.ErrCancelledScan, Message: "fetch cancelled while waiting for slot", Cause: err}
		}
		ips, err := ResolveAndValidate(ctx, c.resolver, parsed.Hostname(), opts.AllowLoopback)
		if err != nil {
			c.release(origin)
			return nil, err
		}

		resp, body, tlsInfo, err := c.doPinnedRequest(ctx, parsed, ips[0], opts)
		c.release(origin)
		if err != nil {
			return nil, err
		}

		if resp.StatusCode >= 300 && resp.StatusCode <= 399 {
			loc := resp.Header.Get("Location")
			if loc == "" {
				return c.buildResult(rawURL, currentURL, origin, resp, body, tlsInfo, redirectChain, crossOriginRedirect, start), nil
			}
			if hop == opts.MaxRedirects {
				return nil, &FetchError{Code: model.ErrHTTPError, Message: fmt.Sprintf("exceeded maximum redirects (%d)", opts.MaxRedirects)}
			}
			nextParsed, err := parsed.Parse(loc)
			if err != nil {
				return nil, &FetchError{Code: model.ErrInvalidUserURL, Message: fmt.Sprintf("invalid redirect Location %q: %v", loc, err), Cause: err}
			}
			redirectChain = append(redirectChain, nextParsed.String())
			// Block HTTPS -> HTTP downgrade unless insecure HTTP explicitly enabled.
			if parsed.Scheme == "https" && strings.EqualFold(nextParsed.Scheme, "http") && !opts.AllowInsecureHTTP {
				return nil, &FetchError{Code: model.ErrUnsafeTarget, Message: fmt.Sprintf("blocked HTTPS-to-HTTP redirect downgrade to %s", nextParsed.String())}
			}
			currentURL = nextParsed.String()
			continue
		}

		return c.buildResult(rawURL, currentURL, origin, resp, body, tlsInfo, redirectChain, crossOriginRedirect, start), nil
	}
	return nil, &FetchError{Code: model.ErrHTTPError, Message: "redirect loop terminated"}
}

func (c *Client) doPinnedRequest(ctx context.Context, parsed *url.URL, pinnedIP netip.Addr, opts Options) (*http.Response, []byte, *model.TLSInfo, error) {
	reqCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	pinnedAddr := net.JoinHostPort(pinnedIP.String(), port)

	dialer := &net.Dialer{Timeout: opts.Timeout}
	transport := &http.Transport{
		Proxy: nil, // Explicitly disable environment HTTP proxies for SSRF safety.
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, pinnedAddr)
		},
		TLSClientConfig: &tls.Config{
			ServerName: parsed.Hostname(),
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, nil, nil, &FetchError{Code: model.ErrInvalidUserURL, Message: err.Error(), Cause: err}
	}
	req.Header.Set("User-Agent", opts.UserAgent)
	req.Header.Set("Accept", "application/json, application/hocon, text/plain;q=0.5")
	if opts.OriginHeader != "" {
		req.Header.Set("Origin", opts.OriginHeader)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, nil, classifyNetErr(err)
	}
	defer resp.Body.Close()

	// Never trust Content-Length alone; enforce strict byte cap on actual stream.
	if resp.ContentLength > opts.MaxBytes {
		return nil, nil, nil, &FetchError{
			Code:    model.ErrHTTPError,
			Message: fmt.Sprintf("declared Content-Length %d exceeds limit %d bytes", resp.ContentLength, opts.MaxBytes),
		}
	}

	limited := io.LimitReader(resp.Body, opts.MaxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, nil, nil, classifyNetErr(err)
	}
	if int64(len(body)) > opts.MaxBytes {
		return nil, nil, nil, &FetchError{
			Code:    model.ErrHTTPError,
			Message: fmt.Sprintf("response body exceeded maximum allowed %d bytes (refusing silent truncation)", opts.MaxBytes),
		}
	}

	var tlsInfo *model.TLSInfo
	if resp.TLS != nil {
		tlsInfo = &model.TLSInfo{
			Version:    tlsVersionName(resp.TLS.Version),
			ServerName: resp.TLS.ServerName,
			Verified:   len(resp.TLS.VerifiedChains) > 0,
		}
	}
	// Strip any sensitive headers before returning metadata.
	resp.Header = security.StripSensitiveHeaders(resp.Header)
	return resp, body, tlsInfo, nil
}

func (c *Client) buildResult(sourceURL, finalURL, finalOrigin string, resp *http.Response, body []byte, tlsInfo *model.TLSInfo, chain []string, cross bool, start time.Time) *Result {
	sum := sha256.Sum256(body)
	corsHeaders := make(map[string]string)
	for _, k := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Methods", "Access-Control-Allow-Headers", "Access-Control-Expose-Headers"} {
		if v := resp.Header.Get(k); v != "" {
			corsHeaders[k] = v
		}
	}
	corsStatus := classifyCORS(corsHeaders["Access-Control-Allow-Origin"])
	return &Result{
		SourceURL:           sourceURL,
		FinalURL:            finalURL,
		FinalOrigin:         finalOrigin,
		HTTPStatus:          resp.StatusCode,
		ContentType:         resp.Header.Get("Content-Type"),
		ContentLength:       resp.ContentLength,
		ByteLength:          int64(len(body)),
		SHA256:              hex.EncodeToString(sum[:]),
		Body:                body,
		CORSStatus:          corsStatus,
		CORSHeaders:         corsHeaders,
		ETag:                resp.Header.Get("ETag"),
		LastModified:        resp.Header.Get("Last-Modified"),
		RedirectChain:       chain,
		CrossOriginRedirect: cross,
		TLSInfo:             tlsInfo,
		DurationMs:          time.Since(start).Milliseconds(),
	}
}

func classifyCORS(acao string) string {
	acao = strings.TrimSpace(acao)
	if acao == "" {
		return "missing"
	}
	if acao == "*" {
		return "allowed"
	}
	return "restricted"
}

func classifyNetErr(err error) error {
	if errors.Is(err, context.Canceled) {
		return &FetchError{Code: model.ErrCancelledScan, Message: "request cancelled", Cause: err}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return &FetchError{Code: model.ErrConnectionTimeout, Message: fmt.Sprintf("connection or read timeout: %v", err), Cause: err}
	}
	msg := err.Error()
	if strings.Contains(msg, "tls:") || strings.Contains(msg, "x509:") {
		return &FetchError{Code: model.ErrTLSFailure, Message: fmt.Sprintf("TLS error: %v", err), Cause: err}
	}
	return &FetchError{Code: model.ErrHTTPError, Message: fmt.Sprintf("HTTP fetch error: %v", err), Cause: err}
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func (c *Client) acquire(ctx context.Context, origin string) error {
	select {
	case c.globalSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	c.mu.Lock()
	osem, ok := c.originSem[origin]
	if !ok {
		osem = make(chan struct{}, c.maxPerOri)
		c.originSem[origin] = osem
	}
	c.mu.Unlock()
	select {
	case osem <- struct{}{}:
		return nil
	case <-ctx.Done():
		<-c.globalSem
		return ctx.Err()
	}
}

func (c *Client) release(origin string) {
	c.mu.Lock()
	osem := c.originSem[origin]
	c.mu.Unlock()
	if osem != nil {
		<-osem
	}
	<-c.globalSem
}
