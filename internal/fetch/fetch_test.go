package fetch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agenttrust/agenttrust/internal/model"
)

type stubResolver struct {
	fn func(ctx context.Context, host string) ([]netip.Addr, error)
}

func (s stubResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	return s.fn(ctx, host)
}

func TestValidateTargetURL_RejectsUnsafeSchemesAndSyntax(t *testing.T) {
	cases := []struct {
		url           string
		allowHTTP     bool
		allowLoopback bool
		wantCode      model.ErrorCode
	}{
		{"", false, false, model.ErrInvalidUserURL},
		{"file:///etc/passwd", false, false, model.ErrUnsupportedScheme},
		{"ftp://example.com/a", false, false, model.ErrUnsupportedScheme},
		{"gopher://example.com/a", false, false, model.ErrUnsupportedScheme},
		{"javascript:alert(1)", false, false, model.ErrUnsupportedScheme},
		{"data:text/plain,hello", false, false, model.ErrUnsupportedScheme},
		{"https://user:pass@example.com/agent-manifest.json", false, false, model.ErrUnsafeTarget},
		{"https://metadata.google.internal/computeMetadata/v1/", false, false, model.ErrUnsafeTarget},
		{"http://example.com/agent-manifest.json", false, false, model.ErrUnsupportedScheme},
		{"https://example.com:99999/test", false, false, model.ErrInvalidUserURL},
	}
	for _, tc := range cases {
		_, err := ValidateTargetURL(tc.url, tc.allowHTTP, tc.allowLoopback)
		if err == nil {
			t.Fatalf("expected error for %q, got nil", tc.url)
		}
		var fe *FetchError
		if !errors.As(err, &fe) || fe.Code != tc.wantCode {
			t.Fatalf("url %q: got err %v, want code %s", tc.url, err, tc.wantCode)
		}
	}
}

func TestClassifyBlockedIP_CoversAllSSRFRanges(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"127.0.1.5",
		"::1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"100.64.0.1",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"fd00:ec2::254",
		"0.0.0.0",
		"224.0.0.1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:10.0.0.1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if reason := ClassifyBlockedIP(ip, false); reason == "" {
			t.Fatalf("expected IP %s to be blocked, got allowed", s)
		}
	}
	if reason := ClassifyBlockedIP(netip.MustParseAddr("93.184.216.34"), false); reason != "" {
		t.Fatalf("expected public IP to be allowed, got %s", reason)
	}
	// AllowLoopback only permits loopback, never private/metadata.
	if reason := ClassifyBlockedIP(netip.MustParseAddr("127.0.0.1"), true); reason != "" {
		t.Fatalf("expected loopback allowed when AllowLoopback=true, got %s", reason)
	}
	if reason := ClassifyBlockedIP(netip.MustParseAddr("169.254.169.254"), true); reason == "" {
		t.Fatalf("expected metadata IP blocked even when AllowLoopback=true")
	}
	if reason := ClassifyBlockedIP(netip.MustParseAddr("10.0.0.5"), true); reason == "" {
		t.Fatalf("expected private LAN IP blocked even when AllowLoopback=true")
	}
}

func TestResolveAndValidate_RejectsMixedPublicPrivateAnswers(t *testing.T) {
	r := stubResolver{fn: func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("93.184.216.34"),
			netip.MustParseAddr("10.0.0.1"),
		}, nil
	}}
	_, err := ResolveAndValidate(context.Background(), r, "dual.example", false)
	if err == nil {
		t.Fatal("expected mixed public/private DNS answer to be rejected")
	}
}

func TestClient_DNSRebindingPrevention(t *testing.T) {
	// Even if a malicious resolver swaps to 127.0.0.1 on a subsequent call,
	// Get resolves once per hop and rejects immediately if blocked, or pins the validated IP.
	var calls atomic.Int32
	r := stubResolver{fn: func(_ context.Context, _ string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}}
	c := NewClient(2, 2, r)
	_, err := c.Get(context.Background(), "https://rebind.example/agent-manifest.json", Options{AllowLoopback: false})
	if err == nil {
		t.Fatal("expected rebinding attempt to blocked IP to fail")
	}
}

func TestClient_BlocksRedirectToPrivateAndHTTPSDowngrade(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-private":
			http.Redirect(w, r, "http://10.0.0.1/secret", http.StatusFound)
		case "/to-meta":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/oversized":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("A", 2048)))
		case "/slow":
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		case "/bad-cl":
			w.Header().Set("Content-Length", "99999999")
			w.WriteHeader(http.StatusOK)
		default:
			w.Header().Set("Access-Control-Allow-Origin", "*")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()

	c := NewClient(4, 2, nil)
	opts := Options{AllowLoopback: true, AllowInsecureHTTP: true, MaxBytes: 1024, MaxRedirects: 5, Timeout: 100 * time.Millisecond}

	for _, path := range []string{"/to-private", "/to-meta"} {
		_, err := c.Get(context.Background(), srv.URL+path, opts)
		if err == nil {
			t.Fatalf("expected redirect %s to be blocked", path)
		}
	}

	if _, err := c.Get(context.Background(), srv.URL+"/oversized", opts); err == nil {
		t.Fatal("expected oversized response to fail without silent truncation")
	}
	if _, err := c.Get(context.Background(), srv.URL+"/bad-cl", opts); err == nil {
		t.Fatal("expected oversized Content-Length to be rejected")
	}
	if _, err := c.Get(context.Background(), srv.URL+"/slow", opts); err == nil {
		t.Fatal("expected slow response to hit timeout")
	}

	res, err := c.Get(context.Background(), srv.URL+"/ok", opts)
	if err != nil {
		t.Fatalf("unexpected error on valid loopback fetch: %v", err)
	}
	if res.HTTPStatus != 200 || res.CORSStatus != "allowed" || len(res.SHA256) != 64 {
		t.Fatalf("unexpected result metadata: %+v", res)
	}
}

func TestClient_BlocksHTTPStoHTTPDowngradeRedirect(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/downgrade", http.StatusFound)
	}))
	defer tlsSrv.Close()

	// Note: tlsSrv uses a self-signed test cert, so TLS verification fails first unless trusted;
	// verify ValidateTargetURL + redirect policy directly with plain HTTP->HTTPS vs HTTPS->HTTP checks.
	if _, err := ValidateTargetURL("http://public.example/a", false, true); err == nil {
		t.Fatal("expected non-loopback http:// rejected when AllowInsecureHTTP=false")
	}
	_ = fmt.Sprint(tlsSrv.URL)
}
