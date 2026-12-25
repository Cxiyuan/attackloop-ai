package wire

import (
	"strings"
	"testing"
)

func formRequest(body string) RawHTTPRequest {
	return RawHTTPRequest{
		Method:  "POST",
		URL:     "http://shop.example.com/search?x=1",
		Headers: []Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}},
		Body:    []byte(body),
	}
}

// Every default variant has metadata, and the registry never exceeds the cap.
func TestWAFVariantRegistryCoversDefaults(t *testing.T) {
	if len(WAFVariantRegistry) < len(DefaultWAFVariants) {
		t.Fatalf("registry has %d entries, defaults are %d", len(WAFVariantRegistry), len(DefaultWAFVariants))
	}
	if len(DefaultWAFVariants) > MaxWAFVariants {
		t.Fatalf("defaults exceed the cap")
	}
	for _, name := range DefaultWAFVariants {
		meta, ok := WAFVariantMetaOf(name)
		if !ok {
			t.Fatalf("no metadata for %q", name)
		}
		if meta.Family == "" || len(meta.AppliesTo) == 0 || meta.Risk == "" || meta.Description == "" {
			t.Fatalf("%q has incomplete metadata: %+v", name, meta)
		}
		// HPP duplicates a parameter, which does change what the application sees;
		// every other protocol variant only changes the encoding or the framing.
		if wantMutable := meta.Family == "hpp"; meta.SemanticSafe == wantMutable {
			t.Fatalf("%q has SemanticSafe=%v for family %q", name, meta.SemanticSafe, meta.Family)
		}
	}
}

// A protocol variant changes the encoding only: same authority, same path.
func TestApplyWAFProtocolVariantKeepsAuthority(t *testing.T) {
	req := formRequest("q=UNION+SELECT")
	out, err := ApplyWAFProtocolVariant(WAFCharsetIBM037, req)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if out.URL != req.URL {
		t.Fatalf("URL changed: %q -> %q", req.URL, out.URL)
	}
	if string(out.Body) == string(req.Body) {
		t.Fatal("the body was not re-encoded")
	}
	ct, ok := wafHeaderValue(out.Headers, "Content-Type")
	if !ok || !strings.Contains(ct, "ibm037") {
		t.Fatalf("Content-Type = %q", ct)
	}
}

// raw_wire stays refused: a WAF variant is never an arbitrary-bytes channel.
func TestApplyWAFProtocolVariantRefusesRawWire(t *testing.T) {
	req := formRequest("q=1")
	req.RawWire = []byte("POST /search HTTP/1.1\r\n\r\nq=1")
	if _, err := ApplyWAFProtocolVariant(WAFCharsetIBM037, req); err == nil {
		t.Fatal("raw_wire must be refused")
	}
}

// A variant that cannot be applied to the request shape reports an error instead
// of silently sending something else.
func TestApplyWAFProtocolVariantReportsInapplicable(t *testing.T) {
	// A multipart variant cannot be compiled for a urlencoded form body: the
	// caller must be told, not silently sent something else.
	if _, err := ApplyWAFProtocolVariant(WAFMultipartQuotedBoundary, formRequest("q=1")); err == nil {
		t.Fatal("an inapplicable variant must be reported, not dropped")
	}
	if _, err := ApplyWAFProtocolVariant("not_a_variant", formRequest("q=1")); err == nil {
		t.Fatal("an unknown variant must be reported")
	}
}

func TestWAFTamperRegistryIsConsistent(t *testing.T) {
	if len(WAFTamperRegistry) == 0 {
		t.Fatal("no tampers")
	}
	seen := map[string]bool{}
	for _, m := range WAFTamperRegistry {
		if seen[m.Name] {
			t.Fatalf("duplicate tamper %q", m.Name)
		}
		seen[m.Name] = true
		if m.Family != "sqli" && m.Family != "cmd" {
			t.Fatalf("%q has unknown family %q", m.Name, m.Family)
		}
		if !m.SemanticSafe {
			t.Fatalf("%q is not semantic-safe", m.Name)
		}
		if m.Description == "" {
			t.Fatalf("%q has no description", m.Name)
		}
	}
	if got := len(WAFTamperNames("sqli")) + len(WAFTamperNames("cmd")); got != len(WAFTamperRegistry) {
		t.Fatalf("family split loses tampers: %d of %d", got, len(WAFTamperRegistry))
	}
}

func TestApplyWAFPayloadTamper(t *testing.T) {
	for _, tc := range []struct {
		name  string
		in    string
		want  string
		error bool
	}{
		{"sqli_comment_split", "1 UNION SELECT 2", "1/**/UNION/**/SELECT/**/2", false},
		{"sqli_keyword_case", "union select 1", "UNION SELECT 1", false},
		{"sqli_space_tab", "1 UNION", "1\tUNION", false},
		{"sqli_space_newline", "1 UNION", "1\nUNION", false},
		{"cmd_sep_newline", "127.0.0.1; id", "127.0.0.1%0aid", false},
		{"cmd_sep_crlf", "127.0.0.1; id", "127.0.0.1%0d%0aid", false},
		{"cmd_sep_pipe", "127.0.0.1; id", "127.0.0.1|id", false},
		{"cmd_sep_or", "127.0.0.1; id", "127.0.0.1||id", false},
		{"cmd_sep_and", "127.0.0.1; id", "127.0.0.1&&id", false},
		{"cmd_ifs", "127.0.0.1; id -u", "127.0.0.1;${IFS}id${IFS}-u", false},
		// A command tamper cannot re-separate a value that has no separator.
		{"cmd_sep_pipe", "127.0.0.1", "", true},
		// A command tamper cannot invent a command.
		{"cmd_sep_pipe", "127.0.0.1; ", "", true},
		{"unknown_tamper", "x", "", true},
	} {
		got, err := ApplyWAFPayloadTamper(tc.name, tc.in)
		if tc.error {
			if err == nil {
				t.Errorf("%s: expected an error, got %q", tc.name, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

// The base64 tamper wraps only the command part and stays bounded.
func TestApplyWAFPayloadTamperBase64(t *testing.T) {
	got, err := ApplyWAFPayloadTamper("cmd_base64", "127.0.0.1; id")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(got, "127.0.0.1; echo ") || !strings.HasSuffix(got, "|base64 -d|sh") {
		t.Fatalf("base64 tamper = %q", got)
	}
	if strings.Contains(got, "; id") {
		t.Fatalf("the plain command survived: %q", got)
	}
}

// A single URL encoding is applied once, not twice.
func TestApplyWAFPayloadTamperURLEncodeOnce(t *testing.T) {
	got, err := ApplyWAFPayloadTamper("sqli_urlencode_once", "1' OR 1=1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1%27%20OR%201%3D1" && got != "1%27%20OR%201=1" {
		t.Fatalf("urlencode tampers = %q", got)
	}
	if strings.Contains(got, "%2527") {
		t.Fatalf("double encoding: %q", got)
	}
}
