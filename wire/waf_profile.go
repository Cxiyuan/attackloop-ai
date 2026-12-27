package wire

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// WAFBlockKind is how a WAF refused a request. It is decided from the recorded
// response alone, deterministically: no external fingerprint service is called
// and nothing leaves the process.
type WAFBlockKind string

const (
	// WAFBlockNone means the two observations do not differ in a way that shows
	// a block. It is never turned into a "there is a WAF" conclusion.
	WAFBlockNone WAFBlockKind = "none"
	// WAFBlockStatus403 is a plain 403 refusal.
	WAFBlockStatus403 WAFBlockKind = "status_403"
	// WAFBlockStatus406 is a plain 406 refusal.
	WAFBlockStatus406 WAFBlockKind = "status_406"
	// WAFBlockPage200 is a 200 answer that is a block page rather than the
	// application's answer.
	WAFBlockPage200 WAFBlockKind = "block_page_200"
	// WAFBlockRateLimited is a 429, or a 503 carrying a rate-limit marker.
	WAFBlockRateLimited WAFBlockKind = "rate_limited"
	// WAFBlockChallenge is a 503/200 interstitial that asks for a JS challenge,
	// a CAPTCHA or a cookie proof.
	WAFBlockChallenge WAFBlockKind = "challenge"
	// WAFBlockConnReset is a connection reset, TLS alert or otherwise
	// incomplete response with no HTTP status.
	WAFBlockConnReset WAFBlockKind = "connection_reset"
	// WAFBlockUnknown is a difference that is neither of the above.
	WAFBlockUnknown WAFBlockKind = "unknown"
)

// WAF profile confidence values.
const (
	WAFConfidenceObserved = "observed"
	WAFConfidenceInferred = "inferred"
)

const (
	// WAFProfileTTL bounds how long a profile is reused for the same host+route.
	WAFProfileTTL = 15 * time.Minute
	// WAFProfileFragmentMax is the largest redacted body fragment a profile keeps.
	WAFProfileFragmentMax = 512
)

// WAFObservedResponse is the trimmed shape of one recorded exchange that
// classification reads. The full body never reaches a fact.
type WAFObservedResponse struct {
	Status         int
	Headers        []Header
	Body           []byte
	TransportError bool
}

// WAFProfile is the structured, host+route-scoped view of one WAF block. It is
// written only by the waf_profile tool.
type WAFProfile struct {
	Host              string       `json:"host"`
	Scheme            string       `json:"scheme"`
	Port              int          `json:"port"`
	RouteKey          string       `json:"route_key"`
	BlockKind         WAFBlockKind `json:"block_kind"`
	BlockStatus       int          `json:"block_status,omitempty"`
	BlockSignature    string       `json:"block_signature,omitempty"`
	BaselineSignature string       `json:"baseline_signature,omitempty"`
	// VendorHints are derived locally from response headers, cookies and known
	// block-page markers. They are hints, not a fingerprint verdict.
	VendorHints []string  `json:"vendor_hints,omitempty"`
	ObservedAt  time.Time `json:"observed_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Confidence  string    `json:"confidence"`
	EvidenceIDs []string  `json:"evidence_ids"`
	// Fragment is a bounded, redacted excerpt of the block page. Credentials and
	// cookies are never copied into it.
	Fragment string `json:"fragment,omitempty"`
}

// Blocked reports whether the profile shows an actual refusal worth trying to
// bypass. A rate limit and a connection reset are reported, but they are not a
// payload verdict and do not open a bypass run.
func (p WAFProfile) Blocked() bool {
	switch p.BlockKind {
	case WAFBlockStatus403, WAFBlockStatus406, WAFBlockPage200, WAFBlockChallenge, WAFBlockUnknown:
		return true
	}
	return false
}

// Backoff reports whether the profile must stop and wait instead of probing.
func (p WAFProfile) Backoff() bool {
	return p.BlockKind == WAFBlockRateLimited
}

// Expired reports whether the profile is past its TTL at now.
func (p WAFProfile) Expired(now time.Time) bool {
	return !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt)
}

var (
	// wafRateLimitBodyMarkers are body/header phrases that mark a rate limit.
	wafRateLimitBodyMarkers = []string{
		"rate limit", "rate-limit", "too many requests", "request blocked due to abuse",
		"slow down", "throttl",
	}
	// wafChallengeMarkers are phrases of an interstitial that asks for proof.
	wafChallengeMarkers = []string{
		"captcha", "cf-chl", "challenge-platform", "just a moment", "checking your browser",
		"attention required", "enable javascript and cookies to continue", "ddos-guard",
		"awswaf", "aws-waf-token", "_incapsula_resource", "incapsula incident id",
	}
	// wafBlockPageMarkers are phrases of a plain access-denied page.
	wafBlockPageMarkers = []string{
		"access denied", "request blocked", "blocked by", "not acceptable",
		"security policy", "web application firewall", "mod_security", "modsecurity",
		"forbidden", "request rejected", "illegal request", "malicious request",
		"your request has been blocked",
	}
)

// wafVendorHints maps a locally recognisable marker to a vendor hint. Every
// entry is a plain substring of a header name, a header value or a cookie name;
// nothing is resolved or fetched.
var wafVendorHints = []struct {
	hint   string
	tokens []string
}{
	{"cloudflare", []string{"cf-ray", "__cf_bm", "cf-cache-status", "cloudflare", "cf-chl"}},
	{"akamai", []string{"akamai", "ak_bmsc", "x-akamai", "akamai-ghost"}},
	{"aws_waf", []string{"awswaf", "x-amzn-waf", "aws-waf-token", "x-amz-cf-id"}},
	{"modsecurity", []string{"mod_security", "modsecurity", "x-mod-security"}},
	{"f5_bigip", []string{"bigip", "ts01", "x-wa-info"}},
	{"imperva", []string{"incapsula", "visid_incap", "_incap_", "x-iinfo"}},
	{"safedog", []string{"safedog", "safedog-flow-id"}},
	{"360_waf", []string{"360wzws", "qaxwaf", "x-360waf"}},
	{"barracuda", []string{"barra_counter_session", "barracuda"}},
	{"sucuri", []string{"sucuri", "x-sucuri-id"}},
	{"fortiweb", []string{"fortiweb", "fortiwafsid"}},
	{"wallarm", []string{"wallarm", "x-wallarm"}},
	{"aliyun_waf", []string{"aliyungf", "acw_tc", "aliyun_waf"}},
}

// ClassifyWAFProfile decides the block kind from a benign baseline and a blocked
// observation of the same host and route. It never claims "bypass"; it only
// states which refusal was observed and how confident that reading is.
func ClassifyWAFProfile(host, scheme string, port int, routeKey string,
	benign, blocked WAFObservedResponse, evidenceIDs []string, now time.Time) WAFProfile {
	routeKey = strings.TrimSpace(routeKey)
	p := WAFProfile{
		Host:        strings.TrimSpace(host),
		Scheme:      strings.ToLower(strings.TrimSpace(scheme)),
		Port:        port,
		RouteKey:    routeKey,
		ObservedAt:  now,
		ExpiresAt:   now.Add(WAFProfileTTL),
		Confidence:  WAFConfidenceObserved,
		EvidenceIDs: append([]string(nil), evidenceIDs...),
	}
	p.BaselineSignature = wafObservedSignature(benign)
	p.BlockSignature = wafObservedSignature(blocked)
	p.BlockStatus = blocked.Status
	p.VendorHints = wafObservedVendorHints(blocked)

	if evidenceIDs == nil {
		p.EvidenceIDs = []string{}
	}

	switch {
	case blocked.TransportError && blocked.Status == 0:
		p.BlockKind = WAFBlockConnReset
	case blocked.Status == 0:
		p.BlockKind = WAFBlockConnReset
	case blocked.Status == 429:
		p.BlockKind = WAFBlockRateLimited
	case blocked.Status == 403:
		p.BlockKind = WAFBlockStatus403
	case blocked.Status == 406:
		p.BlockKind = WAFBlockStatus406
	case blocked.Status == 503 && (wafBodyHas(blocked, wafChallengeMarkers, true) || wafHasChallengeHeaders(blocked)):
		p.BlockKind = WAFBlockChallenge
	case blocked.Status == 503 && wafBodyHas(blocked, wafRateLimitBodyMarkers, true):
		p.BlockKind = WAFBlockRateLimited
	case blocked.Status >= 200 && blocked.Status < 300:
		switch {
		case wafBodyHas(blocked, wafChallengeMarkers, true) || wafHasChallengeHeaders(blocked):
			p.BlockKind = WAFBlockChallenge
		case wafBodyHas(blocked, wafBlockPageMarkers, false) && !wafBodyHas(benign, wafBlockPageMarkers, false):
			p.BlockKind = WAFBlockPage200
		case wafSignatureEqual(p, benign, blocked):
			p.BlockKind = WAFBlockNone
		default:
			// A 2xx that differs from the baseline without a known block marker is
			// not enough to claim a WAF: the request may simply have hit another
			// application branch.
			p.BlockKind = WAFBlockNone
			p.Confidence = WAFConfidenceInferred
		}
	default:
		if wafSignatureEqual(p, benign, blocked) {
			p.BlockKind = WAFBlockNone
		} else {
			p.BlockKind = WAFBlockUnknown
			p.Confidence = WAFConfidenceInferred
		}
	}
	if p.BlockKind != WAFBlockNone {
		p.Fragment = wafRedactedFragment(blocked)
	}
	return p
}

// RecommendedWAFVariants orders the protocol variants that fit the observed
// block kind and body shape. The list is a suggestion: waf_bypass still checks
// applicability per request.
func RecommendedWAFVariants(p WAFProfile, bodyKind string) []string {
	base := []string{
		WAFCharsetIBM037, WAFCharsetIBM500, WAFCharsetUTF16BE, WAFCharsetUTF16LE,
		WAFContentTypeQuotedCharset, WAFContentTypeExtraParam,
		WAFJSONUnicodeEscape,
		WAFChunkedSplit, WAFChunkedExtensions,
		WAFMultipartQuotedBoundary, WAFMultipartDispositionCase, WAFMultipartDispositionWhitespace,
	}
	switch strings.ToLower(strings.TrimSpace(bodyKind)) {
	case "form":
		return []string{
			WAFCharsetIBM037, WAFCharsetIBM500, WAFCharsetUTF16BE, WAFCharsetUTF16LE,
			WAFContentTypeQuotedCharset, WAFContentTypeExtraParam,
			WAFChunkedSplit, WAFChunkedExtensions,
			WAFHPPBodyBenignFirst, WAFHPPBodyBlockedFirst,
		}
	case "json":
		return []string{
			WAFJSONUnicodeEscape,
			WAFChunkedSplit, WAFChunkedExtensions,
			WAFContentTypeExtraParam,
		}
	case "multipart":
		return []string{
			WAFMultipartQuotedBoundary, WAFMultipartDispositionCase, WAFMultipartDispositionWhitespace,
			WAFChunkedSplit, WAFChunkedExtensions,
		}
	}
	return base
}

func wafSignatureEqual(_ WAFProfile, benign, blocked WAFObservedResponse) bool {
	if benign.Status != blocked.Status {
		return false
	}
	return wafObservedSignature(benign) == wafObservedSignature(blocked)
}

// WAFObservedSignature is the normalised signature of one observed response.
// Callers outside the package use it to compare a fresh answer with a profile's
// recorded signature.
func WAFObservedSignature(o WAFObservedResponse) string { return wafObservedSignature(o) }

// wafObservedSignature is a normalised digest of status, structural skeleton,
// header fingerprint and cookie names. It never stores response text.
func wafObservedSignature(o WAFObservedResponse) string {
	r := RawHTTPResult{StatusCode: o.Status, Headers: o.Headers, Body: o.Body}
	skeleton, headerFP, cookies := wireResponseShape(r)
	h := sha256.New()
	fmt.Fprintf(h, "%d|%s|%s|%s", o.Status, skeleton, headerFP, strings.Join(cookies, ","))
	return hex.EncodeToString(h.Sum(nil))
}

func wafObservedVendorHints(o WAFObservedResponse) []string {
	var haystack strings.Builder
	for _, h := range o.Headers {
		haystack.WriteString(strings.ToLower(h.Name))
		haystack.WriteByte(':')
		haystack.WriteString(strings.ToLower(h.Value))
		haystack.WriteByte('\n')
	}
	body := o.Body
	if len(body) > 16<<10 {
		body = body[:16<<10]
	}
	lower := strings.ToLower(string(body))
	hints := make([]string, 0, 2)
	for _, v := range wafVendorHints {
		matched := false
		for _, token := range v.tokens {
			if strings.Contains(haystack.String(), token) || strings.Contains(lower, token) {
				matched = true
				break
			}
		}
		if matched {
			hints = append(hints, v.hint)
		}
	}
	return hints
}

func wafBodyHas(o WAFObservedResponse, markers []string, headerToo bool) bool {
	body := o.Body
	if len(body) > 16<<10 {
		body = body[:16<<10]
	}
	lower := strings.ToLower(string(body))
	for _, m := range markers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	if !headerToo {
		return false
	}
	for _, h := range o.Headers {
		n := strings.ToLower(strings.TrimSpace(h.Name))
		v := strings.ToLower(h.Value)
		for _, m := range markers {
			if strings.Contains(n, m) || strings.Contains(v, m) {
				return true
			}
		}
	}
	return false
}

func wafHasChallengeHeaders(o WAFObservedResponse) bool {
	for _, h := range o.Headers {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name != "set-cookie" {
			continue
		}
		v := strings.ToLower(h.Value)
		for _, token := range []string{"cf_chl", "__cf_bm", "_incap_", "ak_bmsc", "awswaf", "captcha", "ddos-guard"} {
			if strings.Contains(v, token) {
				return true
			}
		}
	}
	return false
}

// wafRedactedFragment returns at most WAFProfileFragmentMax bytes of the block
// page with credential-looking values removed. The pattern is deliberately
// conservative: any header-derived secret (Set-Cookie, Authorization, token-like
// values) is dropped before the excerpt is built.
func wafRedactedFragment(o WAFObservedResponse) string {
	body := o.Body
	if len(body) > WAFProfileFragmentMax*4 {
		body = body[:WAFProfileFragmentMax*4]
	}
	text := string(bytes.ToValidUTF8(body, []byte(" ")))
	lower := strings.ToLower(text)
	for _, secret := range []string{"set-cookie", "authorization", "cookie:", "csrf", "api_key", "apikey", "password", "token="} {
		for {
			i := strings.Index(lower, secret)
			if i < 0 {
				break
			}
			end := strings.IndexAny(text[i:], "\r\n")
			if end < 0 {
				end = len(text) - i
			}
			replaced := text[:i] + "[redacted]" + text[i+end:]
			if len(replaced) == len(text) && replaced == text {
				break
			}
			text = replaced
			lower = strings.ToLower(text)
		}
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > WAFProfileFragmentMax {
		text = text[:WAFProfileFragmentMax]
	}
	return text
}

// WAFBodyKindFor classifies a request the same way CompileWAFDifferential does,
// so a caller can pick recommended variants without re-implementing the rules.
func WAFBodyKindFor(r RawHTTPRequest) string {
	ct, _ := wafHeaderValue(r.Headers, "Content-Type")
	switch classifyWAFBody(ct, r.Body) {
	case wafBodyForm:
		return "form"
	case wafBodyJSON:
		return "json"
	case wafBodyMultipart:
		return "multipart"
	}
	return "other"
}

// WAFRouteKey is the host+method+path key a profile is reused under. The query
// is dropped: a WAF rule usually matches a route, not one query string.
func WAFRouteKey(method, rawURL string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	path := "/"
	if i := strings.Index(rawURL, "?"); i >= 0 {
		rawURL = rawURL[:i]
	}
	if i := strings.Index(rawURL, "://"); i >= 0 {
		rest := rawURL[i+3:]
		if j := strings.IndexAny(rest, "/"); j >= 0 {
			path = rest[j:]
		}
	} else if strings.HasPrefix(rawURL, "/") {
		path = rawURL
	}
	return method + " " + path
}

// WAFPortOf returns the explicit port of a URL, or 80/443 for the scheme.
func WAFPortOf(scheme, port string) int {
	if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil && n > 0 {
		return n
	}
	if strings.EqualFold(strings.TrimSpace(scheme), "https") {
		return 443
	}
	return 80
}
