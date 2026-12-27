package wire

import (
	"strings"
	"testing"
	"time"
)

func wafObserved(status int, headers []Header, body string) WAFObservedResponse {
	return WAFObservedResponse{Status: status, Headers: headers, Body: []byte(body)}
}

// The block kind is decided from the recorded response alone. A rate limit and a
// connection reset are reported but never turned into "a bypass is available".
func TestClassifyWAFProfileBlockKinds(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ok := wafObserved(200, []Header{{Name: "Content-Type", Value: "text/html"}}, "<html><body>search results for hello</body></html>")
	for _, tc := range []struct {
		name   string
		block  WAFObservedResponse
		want   WAFBlockKind
		blocks bool
	}{
		{"403", wafObserved(403, nil, "Forbidden"), WAFBlockStatus403, true},
		{"406", wafObserved(406, nil, "Not Acceptable"), WAFBlockStatus406, true},
		{"200 block page", wafObserved(200, nil, "<html><body>Access Denied by the security policy</body></html>"), WAFBlockPage200, true},
		{"429", wafObserved(429, []Header{{Name: "Retry-After", Value: "30"}}, "Too Many Requests"), WAFBlockRateLimited, false},
		{"503 challenge", wafObserved(503, nil, "<html>Just a moment... checking your browser</html>"), WAFBlockChallenge, true},
		{"connection reset", WAFObservedResponse{TransportError: true}, WAFBlockConnReset, false},
		{"no waf", ok, WAFBlockNone, false},
	} {
		p := ClassifyWAFProfile("shop.example.com", "https", 443, "GET /search", ok, tc.block, []string{"e1"}, now)
		if p.BlockKind != tc.want {
			t.Errorf("%s: block kind = %q, want %q", tc.name, p.BlockKind, tc.want)
		}
		if p.Blocked() != tc.blocks {
			t.Errorf("%s: Blocked() = %v, want %v", tc.name, p.Blocked(), tc.blocks)
		}
		if tc.blocks && len(p.EvidenceIDs) != 1 {
			t.Errorf("%s: evidence ids lost", tc.name)
		}
		if p.ExpiresAt.Sub(p.ObservedAt) != WAFProfileTTL {
			t.Errorf("%s: ttl = %v", tc.name, p.ExpiresAt.Sub(p.ObservedAt))
		}
	}
}

func TestClassifyWAFProfileRateLimitBacksOff(t *testing.T) {
	ok := wafObserved(200, nil, "ok")
	p := ClassifyWAFProfile("a.example.com", "http", 80, "GET /x", ok, wafObserved(429, nil, "slow down"), nil, time.Now())
	if !p.Backoff() {
		t.Fatalf("429 must ask for a backoff, got %q", p.BlockKind)
	}
	if p.Blocked() {
		t.Fatal("a rate limit is not a payload verdict")
	}
	if p.EvidenceIDs == nil {
		t.Fatal("evidence ids must be an empty slice, not nil")
	}
}

// Vendor hints come from local headers and cookies only.
func TestClassifyWAFProfileVendorHints(t *testing.T) {
	ok := wafObserved(200, nil, "ok")
	blocked := wafObserved(403, []Header{
		{Name: "CF-Ray", Value: "8a0d1c2e3f4g5h6i-AMS"},
		{Name: "Set-Cookie", Value: "__cf_bm=abc; path=/"},
	}, "Forbidden")
	p := ClassifyWAFProfile("a.example.com", "https", 443, "GET /", ok, blocked, nil, time.Now())
	if len(p.VendorHints) == 0 || p.VendorHints[0] != "cloudflare" {
		t.Fatalf("vendor hints = %v, want cloudflare first", p.VendorHints)
	}
}

// The fragment a profile keeps is bounded and strips credential-looking values.
func TestWAFProfileFragmentIsBoundedAndRedacted(t *testing.T) {
	body := "<html>Access Denied</html>\r\nset-cookie: session=supersecret\r\nAuthorization: Bearer abc123\r\n" +
		strings.Repeat(" x", 4000)
	blocked := wafObserved(403, nil, body)
	p := ClassifyWAFProfile("a.example.com", "https", 443, "GET /", wafObserved(200, nil, "ok"), blocked, nil, time.Now())
	if len(p.Fragment) > WAFProfileFragmentMax {
		t.Fatalf("fragment is %d bytes, limit %d", len(p.Fragment), WAFProfileFragmentMax)
	}
	lower := strings.ToLower(p.Fragment)
	for _, secret := range []string{"supersecret", "abc123"} {
		if strings.Contains(lower, secret) {
			t.Fatalf("fragment leaked %q: %q", secret, p.Fragment)
		}
	}
}

// A profile is reused under host+route and expires after the TTL.
func TestWAFRouteKeyAndExpiry(t *testing.T) {
	if got := WAFRouteKey("POST", "https://shop.example.com:8443/search?q=1&x=2"); got != "POST /search" {
		t.Fatalf("route key = %q", got)
	}
	if got := WAFPortOf("https", ""); got != 443 {
		t.Fatalf("https port = %d", got)
	}
	if got := WAFPortOf("http", "8080"); got != 8080 {
		t.Fatalf("explicit port = %d", got)
	}
	p := WAFProfile{ExpiresAt: time.Unix(1000, 0)}
	if !p.Expired(time.Unix(1001, 0)) || p.Expired(time.Unix(999, 0)) {
		t.Fatal("expiry is wrong")
	}
}

// Recommended variants never exceed the compile cap and always name real variants.
func TestRecommendedWAFVariantsAreKnown(t *testing.T) {
	p := WAFProfile{BlockKind: WAFBlockStatus403}
	for _, kind := range []string{"form", "json", "multipart", "other", ""} {
		vs := RecommendedWAFVariants(p, kind)
		if len(vs) == 0 || len(vs) > MaxWAFVariants {
			t.Fatalf("%q: %d variants", kind, len(vs))
		}
		for _, v := range vs {
			if _, ok := WAFVariantMetaOf(v); !ok {
				t.Fatalf("%q: unknown variant %q", kind, v)
			}
		}
	}
}

// WAFBodyKindFor classifies the same way the differential compiler does.
func TestWAFBodyKindFor(t *testing.T) {
	req := RawHTTPRequest{
		Method:  "POST",
		URL:     "http://a.example.com/x",
		Headers: []Header{{Name: "Content-Type", Value: "application/json"}},
		Body:    []byte(`{"q":"1"}`),
	}
	if got := WAFBodyKindFor(req); got != "json" {
		t.Fatalf("json body kind = %q", got)
	}
	req.Headers = []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
	req.Body = []byte("q=1")
	if got := WAFBodyKindFor(req); got != "form" {
		t.Fatalf("form body kind = %q", got)
	}
}
