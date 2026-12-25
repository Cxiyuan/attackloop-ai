package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// redteamMemoryRecorder is the task evidence store the red-team tools need: a
// recorder that can also read the exchanges back.
type redteamMemoryRecorder struct {
	mu       sync.Mutex
	seq      int
	answers  map[string]traffic.AccessExchange
	recorded []traffic.WireExchange
}

func newRedteamMemoryRecorder() *redteamMemoryRecorder {
	return &redteamMemoryRecorder{answers: map[string]traffic.AccessExchange{}}
}

func (r *redteamMemoryRecorder) seed(id, method, rawURL string, reqHeaders []traffic.HARHeader, reqBody []byte,
	status int, respHeaders []traffic.HARHeader, respBody string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[id] = traffic.AccessExchange{
		ID: id, Method: method, URL: rawURL, Headers: reqHeaders, Body: reqBody,
		Answer: traffic.NewAccessAnswer(status, respHeaders, []byte(respBody), true),
	}
}

func (r *redteamMemoryRecorder) RecordWireExchange(e traffic.WireExchange) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	id := fmt.Sprintf("1700000000-%04d", r.seq)
	r.recorded = append(r.recorded, e)
	r.answers[id] = traffic.AccessExchange{
		ID: id, Method: e.Method, URL: e.URL,
		Headers: headHeaders(e.RequestHead), Body: append([]byte(nil), e.RequestBody...),
		Answer: traffic.NewAccessAnswer(headStatus(e.ResponseHead), headHeaders(e.ResponseHead),
			append([]byte(nil), e.ResponseBody...), !e.Incomplete),
	}
	return id, nil
}

func (r *redteamMemoryRecorder) AccessExchange(_ context.Context, _ int64, id string) (traffic.AccessExchange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	x, ok := r.answers[id]
	if !ok {
		return traffic.AccessExchange{}, errors.New("not an exchange of this task")
	}
	return x, nil
}

func (r *redteamMemoryRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.recorded)
}

func headHeaders(head []byte) []traffic.HARHeader {
	text := strings.ReplaceAll(string(head), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	out := make([]traffic.HARHeader, 0, len(lines))
	for i, line := range lines {
		if i == 0 || line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out = append(out, traffic.HARHeader{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)})
	}
	return out
}

func headStatus(head []byte) int {
	line := string(head)
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return 0
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return status
}

// redteamCtx builds a scoped worker run with the red-team runtime attached.
func redteamCtx(rec *redteamMemoryRecorder, on bool) context.Context {
	ctx := wireTestContext("9001", []string{"127.0.0.1/32"}, nil)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: 7, ExplorationID: 1, IntentID: 11})
	return WithRedteamRuntime(ctx, fakeRedteamRuntime{on: on, rec: rec})
}

func callTool(t *testing.T, tool actool.CoreTool, ctx context.Context, input map[string]any) actool.Result {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(ctx, raw, &actool.ToolContext{})
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	return res
}

// --- waf_profile ---

func TestWAFProfileRecordsStatus403(t *testing.T) {
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("benign", "GET", "http://127.0.0.1:9999/search?q=hello", nil, nil, 200, nil, "search results for hello")
	rec.seed("blocked", "GET", "http://127.0.0.1:9999/search?q=1+UNION+SELECT", nil, nil, 403,
		[]traffic.HARHeader{{Name: "Content-Type", Value: "text/html"}}, "Request blocked by the web application firewall")

	tsx := NewToolSet(store, "worker")
	res := callTool(t, tsx.wafProfileTool(), redteamCtx(rec, true), map[string]any{
		"blocked_exchange_id": "blocked",
		"benign_exchange_id":  "benign",
	})
	if res.IsError {
		t.Fatalf("waf_profile failed: %s", res.Flatten())
	}
	var out struct {
		ProfileID   int64    `json:"profile_id"`
		BlockKind   string   `json:"block_kind"`
		BlockStatus int      `json:"block_status"`
		EvidenceIDs []string `json:"evidence_ids"`
		Worth       bool     `json:"worth_bypassing"`
		Fragment    string   `json:"fragment"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output: %v %q", err, res.Flatten())
	}
	if out.BlockKind != "status_403" || out.BlockStatus != 403 || out.ProfileID == 0 || !out.Worth {
		t.Fatalf("profile = %+v", out)
	}
	if len(out.EvidenceIDs) != 2 {
		t.Fatalf("evidence ids = %v", out.EvidenceIDs)
	}
	if strings.Contains(strings.ToLower(out.Fragment), "cookie") {
		t.Fatalf("the fragment kept a credential header: %q", out.Fragment)
	}
	facts, err := store.FactsBySubtype("waf_profile")
	if err != nil || len(facts) != 1 {
		t.Fatalf("profile facts = %d, %v", len(facts), err)
	}
	// The tool is the only writer: record_fact must not accept the subtype.
	if _, _, err := decodeRecordFactInput([]byte(`{"facts":[{"summary":"x","subtype":"waf_profile"}]}`)); err == nil {
		t.Fatal("record_fact accepted a tool-owned subtype")
	}
}

func TestWAFProfileRefusesWithoutSwitchAndWithoutRecorder(t *testing.T) {
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("blocked", "GET", "http://127.0.0.1:9999/x", nil, nil, 403, nil, "Forbidden")
	in := map[string]any{"blocked_exchange_id": "blocked"}

	off := callTool(t, NewToolSet(store, "worker").wafProfileTool(), redteamCtx(rec, false), in)
	if !off.IsError || !strings.Contains(off.Flatten(), "switch is off") {
		t.Fatalf("switch off: %v %q", off.IsError, off.Flatten())
	}
	noRec := callTool(t, NewToolSet(store, "worker").wafProfileTool(), redteamCtx(nil, true), in)
	if !noRec.IsError || !strings.Contains(noRec.Flatten(), "evidence storage is unavailable") {
		t.Fatalf("no recorder: %v %q", noRec.IsError, noRec.Flatten())
	}
	if rec.count() != 0 {
		t.Fatalf("%d requests were sent by a refused call", rec.count())
	}
	if facts, _ := store.FactsBySubtype("waf_profile"); len(facts) != 0 {
		t.Fatalf("%d facts were written by a refused call", len(facts))
	}
}

// --- waf_bypass ---

// wafLabServer is the smallest faithful model of the two layers a WAF bypass
// has to cross: a filter that matches the plain keyword and an application that
// shows a database error on an unbalanced quote.
type wafLabServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	keyword  string
}

func newWAFLabServer(t *testing.T, keyword string) *wafLabServer {
	t.Helper()
	s := &wafLabServer{keyword: keyword}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests++
		s.mu.Unlock()
		q := r.URL.Query().Get("q")
		if s.keyword != "" && strings.Contains(q, s.keyword) {
			w.WriteHeader(403)
			_, _ = w.Write([]byte("Request blocked by the web application firewall"))
			return
		}
		if strings.Count(q, "'")%2 == 1 {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("SQLSTATE[42000]: Syntax error or access violation"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *wafLabServer) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func TestWAFBypassConfirmsSQLiOnlyThroughTheSemanticOracle(t *testing.T) {
	srv := newWAFLabServer(t, "UNION SELECT")
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("benign", "GET", srv.URL+"/search?q=hello", nil, nil, 200, nil, "ok")
	rec.seed("blocked", "GET", srv.URL+"/search?q=1%20UNION%20SELECT", nil, nil, 403, nil,
		"Request blocked by the web application firewall")

	tsx := NewToolSet(store, "worker")
	ctx := redteamCtx(rec, true)
	res := callTool(t, tsx.wafBypassTool(), ctx, map[string]any{
		"blocked_exchange_id": "blocked",
		"benign_exchange_id":  "benign",
		"mode":                "payload",
		"tampers":             []string{"sqli_comment_split"},
		"verify": map[string]any{
			"type": "sqli_boolean", "param": "q", "in": "query",
		},
	})
	if res.IsError {
		t.Fatalf("waf_bypass failed: %s", res.Flatten())
	}
	var out struct {
		RequestsSent     int  `json:"requests_sent"`
		SemanticVerified bool `json:"semantic_verified"`
		Candidates       []struct {
			Tamper           string `json:"tamper"`
			SemanticVerified bool   `json:"semantic_verified"`
			Verify           struct {
				Verdict string `json:"verdict"`
			} `json:"verify"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output: %v %q", err, res.Flatten())
	}
	if !out.SemanticVerified {
		t.Fatalf("no semantic verdict: %s", res.Flatten())
	}
	if out.RequestsSent == 0 || out.RequestsSent > wafBypassMaxRequests {
		t.Fatalf("requests sent = %d", out.RequestsSent)
	}
	if len(out.Candidates) == 0 || out.Candidates[0].Tamper != "sqli_comment_split" ||
		!out.Candidates[0].SemanticVerified || out.Candidates[0].Verify.Verdict != "confirmed" {
		t.Fatalf("candidates = %+v", out.Candidates)
	}
	if srv.count() > wafBypassMaxRequests {
		t.Fatalf("the lab saw %d requests, budget is %d", srv.count(), wafBypassMaxRequests)
	}
	// The confirmed bypass is recorded as a new profile fact.
	facts, err := store.FactsBySubtype("waf_profile")
	if err != nil || len(facts) == 0 {
		t.Fatalf("bypass fact = %d, %v", len(facts), err)
	}
}

func TestWAFBypassReportsUnverifiedCandidateWithoutOracleProof(t *testing.T) {
	// A filter that lets everything through but an application that never breaks:
	// the transform "passes" the WAF and still proves nothing.
	srv := newWAFLabServer(t, "")
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("blocked", "GET", srv.URL+"/search?q=hello", nil, nil, 403, nil, "Forbidden")

	tsx := NewToolSet(store, "worker")
	res := callTool(t, tsx.wafBypassTool(), redteamCtx(rec, true), map[string]any{
		"blocked_exchange_id": "blocked",
		"mode":                "payload",
		"tampers":             []string{"sqli_comment_split"},
		"verify":              map[string]any{"type": "sqli_boolean", "param": "q", "in": "query"},
	})
	if res.IsError {
		t.Fatalf("waf_bypass failed: %s", res.Flatten())
	}
	var out struct {
		SemanticVerified     bool `json:"semantic_verified"`
		UnverifiedCandidates int  `json:"unverified_candidates"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output: %v %q", err, res.Flatten())
	}
	if out.SemanticVerified {
		t.Fatalf("a non-injectable backend must not be confirmed: %s", res.Flatten())
	}
	if facts, _ := store.FactsBySubtype("waf_profile"); len(facts) != 0 {
		t.Fatalf("a bypass fact was written without a confirmed verdict")
	}
}

func TestWAFBypassStopsWhenTheBlockNoLongerReproduces(t *testing.T) {
	// The recorded exponent says 403 but the target now answers 200: nothing can
	// be claimed.
	srv := newWAFLabServer(t, "")
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("blocked", "GET", srv.URL+"/search?q=hello", nil, nil, 403, nil, "Forbidden")

	res := callTool(t, NewToolSet(store, "worker").wafBypassTool(), redteamCtx(rec, true), map[string]any{
		"blocked_exchange_id": "blocked",
		"mode":                "protocol",
	})
	var out struct {
		Stopped      string `json:"stopped"`
		RequestsSent int    `json:"requests_sent"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("output: %v %q", err, res.Flatten())
	}
	if out.Stopped != "block_no_longer_reproducible" || out.RequestsSent != 1 {
		t.Fatalf("outcome = %+v (%s)", out, res.Flatten())
	}
}

func TestWAFBypassRequiresAnOracleForPayloadMode(t *testing.T) {
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("blocked", "GET", "http://127.0.0.1:1/x?q=1", nil, nil, 403, nil, "Forbidden")
	res := callTool(t, NewToolSet(store, "worker").wafBypassTool(), redteamCtx(rec, true), map[string]any{
		"blocked_exchange_id": "blocked",
		"mode":                "payload",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "needs verify") {
		t.Fatalf("payload without verify: %v %q", res.IsError, res.Flatten())
	}
	if rec.count() != 0 {
		t.Fatalf("%d requests sent by a refused call", rec.count())
	}
}

func TestWAFBypassRefusesOutOfScopeTarget(t *testing.T) {
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("blocked", "GET", "http://10.99.99.99:8080/search?q=1", nil, nil, 403, nil, "Forbidden")
	res := callTool(t, NewToolSet(store, "worker").wafBypassTool(), redteamCtx(rec, true), map[string]any{
		"blocked_exchange_id": "blocked",
		"mode":                "protocol",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "blocked") {
		t.Fatalf("out of scope: %v %q", res.IsError, res.Flatten())
	}
	if rec.count() != 0 {
		t.Fatalf("%d requests were sent out of scope", rec.count())
	}
}
