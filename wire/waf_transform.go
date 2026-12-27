package wire

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// WAFVariantMeta describes one of the deterministic protocol variants. The
// metadata is data, not a promise: ApplicableTo names the request shapes the
// variant can be compiled for, and SemanticSafe says whether applying it keeps
// the payload semantics the application (not the WAF) will parse.
type WAFVariantMeta struct {
	Name         string   `json:"name"`
	Family       string   `json:"family"`     // charset | content_type | json | chunked | multipart | hpp
	AppliesTo    []string `json:"applies_to"` // form | json | multipart | any
	Risk         string   `json:"risk"`       // low | medium
	SemanticSafe bool     `json:"semantic_safe"`
	Description  string   `json:"description"`
}

// WAFVariantRegistry lists every protocol variant this package can compile,
// with its family, applicability and whether it preserves payload semantics.
var WAFVariantRegistry = []WAFVariantMeta{
	{WAFCharsetIBM037, "charset", []string{"form"}, "low", true,
		"re-encode the urlencoded body in IBM037 and declare charset=ibm037"},
	{WAFCharsetIBM500, "charset", []string{"form"}, "low", true,
		"re-encode the urlencoded body in IBM500 and declare charset=ibm500"},
	{WAFCharsetUTF16BE, "charset", []string{"form"}, "low", true,
		"re-encode the urlencoded body as UTF-16BE and declare charset=utf-16be"},
	{WAFCharsetUTF16LE, "charset", []string{"form"}, "low", true,
		"re-encode the urlencoded body as UTF-16LE and declare charset=utf-16le"},
	{WAFContentTypeQuotedCharset, "content_type", []string{"form"}, "low", true,
		"quote the charset parameter of Content-Type"},
	{WAFContentTypeExtraParam, "content_type", []string{"any"}, "low", true,
		"append an extra content-type parameter the server ignores"},
	{WAFJSONUnicodeEscape, "json", []string{"json"}, "low", true,
		"rewrite sensitive JSON keys/values as \\uXXXX escapes"},
	{WAFChunkedSplit, "chunked", []string{"any"}, "low", true,
		"split the body into 1-byte Transfer-Encoding: chunked frames"},
	{WAFChunkedExtensions, "chunked", []string{"any"}, "low", true,
		"send chunked frames with chunk extensions"},
	{WAFMultipartQuotedBoundary, "multipart", []string{"multipart"}, "low", true,
		"quote the multipart boundary parameter"},
	{WAFMultipartDispositionCase, "multipart", []string{"multipart"}, "low", true,
		"change the casing of Content-Disposition inside the multipart body"},
	{WAFMultipartDispositionWhitespace, "multipart", []string{"multipart"}, "low", true,
		"add optional whitespace after Content-Disposition:"},
	{WAFHPPQueryBenignFirst, "hpp", []string{"any"}, "low", false,
		"duplicate the query parameter with the benign value first"},
	{WAFHPPQueryBlockedFirst, "hpp", []string{"any"}, "low", false,
		"duplicate the query parameter with the blocked value first"},
	{WAFHPPBodyBenignFirst, "hpp", []string{"form"}, "low", false,
		"duplicate the form field with the benign value first"},
	{WAFHPPBodyBlockedFirst, "hpp", []string{"form"}, "low", false,
		"duplicate the form field with the blocked value first"},
}

// WAFVariantMetaOf returns the metadata of a variant name.
func WAFVariantMetaOf(name string) (WAFVariantMeta, bool) {
	for _, m := range WAFVariantRegistry {
		if m.Name == name {
			return m, true
		}
	}
	return WAFVariantMeta{}, false
}

// WAFProtocolVariantsFor lists the variants whose AppliesTo covers the body kind
// (form|json|multipart|any) in registry order.
func WAFProtocolVariantsFor(bodyKind string) []string {
	bodyKind = strings.ToLower(strings.TrimSpace(bodyKind))
	out := make([]string, 0, len(WAFVariantRegistry))
	for _, m := range WAFVariantRegistry {
		for _, scope := range m.AppliesTo {
			if scope == "any" || scope == bodyKind {
				out = append(out, m.Name)
				break
			}
		}
	}
	return out
}

// ApplyWAFProtocolVariant compiles one named protocol variant of req. The
// authority (scheme://host:port) and the path are preserved; only the body
// encoding, the framing or an ignorable parameter changes. req is used as its
// own benign baseline, so variants that need a benign/blocked difference (HPP)
// report "not applicable".
func ApplyWAFProtocolVariant(variant string, req RawHTTPRequest) (RawHTTPRequest, error) {
	return ApplyWAFProtocolVariantWithBaseline(variant, req, req)
}

// ApplyWAFProtocolVariantWithBaseline is ApplyWAFProtocolVariant with an explicit
// benign baseline, which the HPP variants need.
func ApplyWAFProtocolVariantWithBaseline(variant string, req, benign RawHTTPRequest) (RawHTTPRequest, error) {
	variant = strings.TrimSpace(variant)
	if variant == "" {
		return RawHTTPRequest{}, fmt.Errorf("a protocol variant name is required")
	}
	if _, ok := WAFVariantMetaOf(variant); !ok {
		return RawHTTPRequest{}, fmt.Errorf("unknown protocol variant %q", variant)
	}
	if len(req.RawWire) > 0 || len(benign.RawWire) > 0 {
		return RawHTTPRequest{}, fmt.Errorf("protocol variants refuse raw_wire: give a structured request")
	}
	base := benign
	if strings.TrimSpace(base.URL) == "" {
		base = req
	}
	compiled, err := CompileWAFDifferential(WAFDifferentialRequest{
		BenignBaseline: base,
		BlockedProbe:   req,
		Variants:       []string{variant},
	})
	if err != nil {
		return RawHTTPRequest{}, err
	}
	if len(compiled) != 1 {
		return RawHTTPRequest{}, fmt.Errorf("variant %q compiled to %d requests, expected 1", variant, len(compiled))
	}
	out := compiled[0].Request
	// A variant may legitimately rewrite the query (the HPP variants duplicate a
	// parameter), while scheme, host, port and path always stay the caller's. Take
	// the query from the compiled request and everything else from the caller, so a
	// benign baseline on another route of the same origin cannot break the variant
	// and a rewrite can never move the request.
	got, gerr := url.Parse(out.URL)
	want, werr := url.Parse(req.URL)
	if gerr != nil || werr != nil {
		out.URL = req.URL
		return out, nil
	}
	pinned := *want
	if got.RawQuery != want.RawQuery {
		pinned.RawQuery = got.RawQuery
	}
	out.URL = pinned.String()
	return out, nil
}

// WAFTamperMeta describes one payload-level transform. A tamper only rewrites
// the value of one parameter, never the whole request.
type WAFTamperMeta struct {
	Name         string `json:"name"`
	Family       string `json:"family"` // sqli | cmd
	SemanticSafe bool   `json:"semantic_safe"`
	Description  string `json:"description"`
}

// WAFTamperRegistry lists the payload tampers this package applies. Every one
// is deterministic and bounded: no random garbage is generated.
var WAFTamperRegistry = []WAFTamperMeta{
	{"sqli_comment_split", "sqli", true, "replace whitespace between SQL tokens with /**/"},
	{"sqli_keyword_case", "sqli", true, "change the case of SQL keywords"},
	{"sqli_space_tab", "sqli", true, "replace spaces with %09"},
	{"sqli_space_newline", "sqli", true, "replace spaces with %0a"},
	{"cmd_sep_newline", "cmd", true, "replace the ';' separator with %0a"},
	{"cmd_sep_crlf", "cmd", true, "replace the ';' separator with %0d%0a"},
	{"cmd_sep_pipe", "cmd", true, "replace the ';' separator with |"},
	{"cmd_sep_or", "cmd", true, "replace the ';' separator with ||"},
	{"cmd_sep_and", "cmd", true, "replace the ';' separator with &&"},
	{"cmd_ifs", "cmd", true, "replace shell spaces with ${IFS}"},
	{"cmd_base64", "cmd", true, "wrap the command as echo <b64>|base64 -d|sh"},
}

// WAFTamperMetaOf returns the metadata of a tamper name.
func WAFTamperMetaOf(name string) (WAFTamperMeta, bool) {
	name = strings.TrimSpace(name)
	for _, m := range WAFTamperRegistry {
		if m.Name == name {
			return m, true
		}
	}
	return WAFTamperMeta{}, false
}

// WAFTamperNames lists the tampers of one family ("" = every family) in
// registry order.
func WAFTamperNames(family string) []string {
	family = strings.ToLower(strings.TrimSpace(family))
	out := make([]string, 0, len(WAFTamperRegistry))
	for _, m := range WAFTamperRegistry {
		if family == "" || m.Family == family {
			out = append(out, m.Name)
		}
	}
	return out
}

// wafSQLKeywords is the closed list the case tamper upper-cases.
var wafSQLKeywords = map[string]bool{
	"union": true, "select": true, "from": true, "where": true, "and": true,
	"or": true, "not": true, "sleep": true, "benchmark": true, "concat": true,
	"information_schema": true, "order": true, "by": true, "group": true,
	"having": true, "limit": true, "offset": true, "waitfor": true,
	"delay": true, "case": true, "when": true, "then": true, "else": true,
	"end": true, "null": true, "cast": true, "convert": true,
	"extractvalue": true, "updatexml": true, "like": true, "insert": true,
	"update": true, "delete": true, "into": true, "outfile": true,
	"load_file": true, "exists": true, "between": true, "is": true,
}

var (
	wafSpaceRunRe    = regexp.MustCompile(`[ \t]+`)
	wafKeywordWordRe = regexp.MustCompile(`(?i)\b[a-z_]+\b`)
)

// ApplyWAFPayloadTamper applies one named tamper to one parameter value.
func ApplyWAFPayloadTamper(name, value string) (string, error) {
	meta, ok := WAFTamperMetaOf(name)
	if !ok {
		return "", fmt.Errorf("unknown tamper %q", name)
	}
	if !meta.SemanticSafe {
		return "", fmt.Errorf("tamper %q changes the payload semantics and is not applied", name)
	}
	switch meta.Name {
	case "sqli_comment_split":
		return wafSpaceRunRe.ReplaceAllString(value, "/**/"), nil
	case "sqli_keyword_case":
		return wafKeywordWordRe.ReplaceAllStringFunc(value, func(word string) string {
			if wafIsSQLKeyword(word) {
				return strings.ToUpper(word)
			}
			return word
		}), nil
	case "sqli_space_tab":
		// A literal tab: the parameter encoder turns it into %09 exactly once.
		// Writing "%09" here would be encoded again to %2509.
		return strings.ReplaceAll(value, " ", "\t"), nil
	case "sqli_space_newline":
		return strings.ReplaceAll(value, " ", "\n"), nil
	case "cmd_sep_newline", "cmd_sep_crlf", "cmd_sep_pipe", "cmd_sep_or", "cmd_sep_and":
		prefix, command, err := wafSplitCommandValue(value)
		if err != nil {
			return "", fmt.Errorf("tamper %q: %w", name, err)
		}
		sep := map[string]string{
			// Real control characters: the parameter encoder turns them into %0A and
			// %0D%0A exactly once. Writing "%0a" here would be encoded to %250a.
			"cmd_sep_newline": "\n",
			"cmd_sep_crlf":    "\r\n",
			"cmd_sep_pipe":    "|",
			"cmd_sep_or":      "||",
			"cmd_sep_and":     "&&",
		}[meta.Name]
		return prefix + sep + command, nil
	case "cmd_ifs":
		return strings.ReplaceAll(value, " ", "${IFS}"), nil
	case "cmd_base64":
		prefix, command, err := wafSplitCommandValue(value)
		if err != nil {
			return "", fmt.Errorf("tamper %q: %w", name, err)
		}
		if len(command) > 1024 {
			return "", fmt.Errorf("tamper %q: the command is longer than 1024 bytes", name)
		}
		encoded := base64.StdEncoding.EncodeToString([]byte(command))
		return prefix + "; echo " + encoded + "|base64 -d|sh", nil
	}
	return "", fmt.Errorf("tamper %q is not implemented", name)
}

func wafIsSQLKeyword(word string) bool {
	return wafSQLKeywords[strings.ToLower(word)]
}

// wafSplitCommandValue splits an injected value at its first ';' into the
// untouched prefix (the application's own value) and the command that follows.
// A value without a ';' cannot be re-separated, so it is refused instead of
// being mangled.
func wafSplitCommandValue(value string) (prefix, command string, err error) {
	i := strings.Index(value, ";")
	if i < 0 {
		return "", "", fmt.Errorf("the value has no ';' separator between the original value and the command")
	}
	prefix = value[:i]
	command = strings.TrimLeft(value[i+1:], " \t")
	if command == "" {
		return "", "", fmt.Errorf("the value has nothing after its ';' separator")
	}
	return prefix, command, nil
}
