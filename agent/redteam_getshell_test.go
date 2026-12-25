package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// shellLab is a tiny model of a target: an injectable endpoint, an upload
// endpoint and a file endpoint that behaves like the uploaded PHP shell. It is a
// simulation, not a shell: it recognises the marker command shape and the
// self-delete request, and answers `id` with a fixed identity.
type shellLab struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	files    map[string]string
	reflect  bool
}

func newShellLab(t *testing.T) *shellLab {
	t.Helper()
	s := &shellLab{files: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.Close)
	return s
}

func (s *shellLab) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests++
	s.mu.Unlock()
	switch {
	case r.URL.Path == "/ping":
		s.inject(w, r, r.URL.Query().Get("host"))
	case r.URL.Path == "/echo":
		s.inject(w, r, r.URL.Query().Get("host"))
	case r.URL.Path == "/upload":
		name, content, err := readUpload(r)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		s.mu.Lock()
		s.files[name] = content
		s.mu.Unlock()
		_, _ = io.WriteString(w, "uploaded")
	case strings.HasPrefix(r.URL.Path, "/uploads/"):
		name := strings.TrimPrefix(r.URL.Path, "/uploads/")
		s.mu.Lock()
		content, ok := s.files[name]
		s.mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			return
		}
		if !s.shellTokenOK(r, content) {
			w.WriteHeader(404)
			return
		}
		cmd := r.URL.Query().Get("cmd")
		if cmd == "__artex_cleanup__" {
			s.mu.Lock()
			delete(s.files, name)
			s.mu.Unlock()
			_, _ = io.WriteString(w, "ARTEX-REMOVED")
			return
		}
		_, _ = io.WriteString(w, runLabCommand(cmd))
	default:
		w.WriteHeader(404)
	}
}

func (s *shellLab) inject(w http.ResponseWriter, r *http.Request, value string) {
	if s.reflect {
		_, _ = io.WriteString(w, "you sent: "+value)
		return
	}
	const sep = "127.0.0.1; "
	if !strings.HasPrefix(value, sep) {
		_, _ = io.WriteString(w, "no injection here")
		return
	}
	_, _ = io.WriteString(w, runLabCommand(strings.TrimPrefix(value, sep)))
}

// shellTokenOK mirrors the token gate the generated PHP shell enforces.
func (s *shellLab) shellTokenOK(r *http.Request, content string) bool {
	const marker = "$t='"
	i := strings.Index(content, marker)
	if i < 0 {
		return false
	}
	rest := content[i+len(marker):]
	j := strings.Index(rest, "'")
	if j <= 0 {
		return false
	}
	token := rest[:j]
	for name, values := range r.Header {
		if !strings.HasPrefix(strings.ToLower(name), "x-ar") {
			continue
		}
		for _, v := range values {
			if v == token {
				return true
			}
		}
	}
	return false
}

func readUpload(r *http.Request) (name, content string, err error) {
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		return "", "", err
	}
	for _, headers := range r.MultipartForm.File {
		for _, header := range headers {
			f, err := header.Open()
			if err != nil {
				return "", "", err
			}
			data, err := io.ReadAll(io.LimitReader(f, 1<<20))
			_ = f.Close()
			if err != nil {
				return "", "", err
			}
			return header.Filename, string(data), nil
		}
	}
	return "", "", http.ErrMissingFile
}

// runLabCommand answers the marker command and a couple of reconnaissance
// commands; anything else prints nothing.
func runLabCommand(cmd string) string {
	const pre = `printf 'ARTEX-%s\n' "$(printf '%s' '`
	if i := strings.Index(cmd, pre); i >= 0 {
		rest := cmd[i+len(pre):]
		if j := strings.Index(rest, "' | rev)"); j > 0 {
			return MarkerExpectedToken(rest[:j])
		}
	}
	switch strings.TrimSpace(cmd) {
	case "id":
		return "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
	case "whoami":
		return "www-data"
	}
	return ""
}

// dbSession builds one session row for the lifecycle tests.
func dbSession(store *db.ExplorationStore, taskID, kind, state string) db.RedteamSession {
	now := time.Now()
	verified := now
	return db.RedteamSession{
		TaskID: taskID, ExplorationID: store.ID(), IntentID: 11,
		Kind: kind, State: state,
		Host: "127.0.0.1", URL: "http://127.0.0.1/x", Method: "GET",
		Param: "host", Location: "query", RenderTemplate: "127.0.0.1; {{CMD}}",
		SeedExchangeID: "seed", AuthExchangeID: "seed",
		MarkerHash: "deadbeef", VerifiedAt: &verified, ExpiresAt: now.Add(time.Hour),
		Cleanup: []byte(`{}`),
	}
}

func (s *shellLab) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

func (s *shellLab) hasFile(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.files[name]
	return ok
}

// --- cmd_http ---

func TestGetShellCmdHTTPOpenExecClose(t *testing.T) {
	lab := newShellLab(t)
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("seed", "GET", lab.URL+"/ping?host=127.0.0.1", nil, nil, 200, nil, "no injection here")

	tsx := NewToolSet(store, "worker")
	ctx := redteamCtx(rec, true)
	open := callTool(t, tsx.getshellOpenTool(), ctx, map[string]any{
		"kind":             "cmd_http",
		"seed_exchange_id": "seed",
		"param":            "host",
		"in":               "query",
		"template":         "127.0.0.1; {{CMD}}",
		"expires_in_s":     1800,
	})
	if open.IsError {
		t.Fatalf("getshell_open failed: %s", open.Flatten())
	}
	var opened struct {
		SessionID    int64  `json:"session_id"`
		State        string `json:"state"`
		Verified     bool   `json:"verified"`
		Verdict      string `json:"verdict"`
		FootholdID   int64  `json:"foothold_fact_id"`
		CapabilityID int64  `json:"capability_fact_id"`
		EvidenceIDs  []string `json:"evidence_ids"`
	}
	if err := json.Unmarshal([]byte(open.Flatten()), &opened); err != nil {
		t.Fatalf("open output: %v %q", err, open.Flatten())
	}
	if !opened.Verified || opened.State != "active" || opened.SessionID == 0 ||
		opened.Verdict != MarkerConfirmed || opened.FootholdID == 0 || opened.CapabilityID == 0 {
		t.Fatalf("open = %+v", opened)
	}
	if len(opened.EvidenceIDs) < 2 {
		t.Fatalf("marker evidence = %v", opened.EvidenceIDs)
	}
	if facts, _ := store.FactsBySubtype("foothold"); len(facts) != 1 {
		t.Fatalf("foothold facts = %d", len(facts))
	}
	if caps, _ := store.FactsBySubtype("capability"); len(caps) != 1 {
		t.Fatalf("capability facts = %d", len(caps))
	}

	exec := callTool(t, tsx.getshellExecTool(), ctx, map[string]any{
		"session_id": opened.SessionID, "command": "id",
	})
	if exec.IsError {
		t.Fatalf("getshell_exec id failed: %s", exec.Flatten())
	}
	var ran struct {
		Status      string   `json:"status"`
		Output      string   `json:"output"`
		ExchangeIDs []string `json:"exchange_ids"`
	}
	if err := json.Unmarshal([]byte(exec.Flatten()), &ran); err != nil {
		t.Fatalf("exec output: %v %q", err, exec.Flatten())
	}
	if ran.Status != "ok" || !strings.Contains(ran.Output, "uid=33(") || len(ran.ExchangeIDs) == 0 {
		t.Fatalf("exec = %+v", ran)
	}

	// A dangerous command is refused before anything is sent.
	before := lab.count()
	danger := callTool(t, tsx.getshellExecTool(), ctx, map[string]any{
		"session_id": opened.SessionID, "command": "rm -rf /",
	})
	if !danger.IsError || !strings.Contains(danger.Flatten(), "refused") ||
		!strings.Contains(danger.Flatten(), "ask_operator") {
		t.Fatalf("dangerous command: %v %q", danger.IsError, danger.Flatten())
	}
	if lab.count() != before {
		t.Fatalf("a refused command sent %d requests", lab.count()-before)
	}

	closing := callTool(t, tsx.getshellCloseTool(), ctx, map[string]any{"session_id": opened.SessionID})
	if closing.IsError {
		t.Fatalf("getshell_close failed: %s", closing.Flatten())
	}
	var closed struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal([]byte(closing.Flatten()), &closed); err != nil {
		t.Fatalf("close output: %v %q", err, closing.Flatten())
	}
	if closed.State != "closed" {
		t.Fatalf("close state = %q", closed.State)
	}
	if sessions, _ := store.RedteamSessions(context.Background(), []string{"active"}, 10); len(sessions) != 0 {
		t.Fatalf("an active session survived close: %d", len(sessions))
	}
}

// A reflected input proves nothing: no session, no foothold, no capability.
func TestGetShellOpenReflectedOnlyOpensNothing(t *testing.T) {
	lab := newShellLab(t)
	lab.reflect = true
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("seed", "GET", lab.URL+"/echo?host=127.0.0.1", nil, nil, 200, nil, "no injection here")

	res := callTool(t, NewToolSet(store, "worker").getshellOpenTool(), redteamCtx(rec, true), map[string]any{
		"kind":             "cmd_http",
		"seed_exchange_id": "seed",
		"param":            "host",
		"in":               "query",
		"template":         "127.0.0.1; {{CMD}}",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "reflected_only") {
		t.Fatalf("reflected open: %v %q", res.IsError, res.Flatten())
	}
	if facts, _ := store.FactsBySubtype("foothold"); len(facts) != 0 {
		t.Fatalf("a reflected input wrote %d foothold facts", len(facts))
	}
	if caps, _ := store.FactsBySubtype("capability"); len(caps) != 0 {
		t.Fatalf("a reflected input wrote %d capability facts", len(caps))
	}
	if sessions, _ := store.RedteamSessions(context.Background(), nil, 10); len(sessions) != 0 {
		t.Fatalf("a reflected input opened %d sessions", len(sessions))
	}
}

func TestGetShellRefusesWhenTheSwitchIsOff(t *testing.T) {
	lab := newShellLab(t)
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("seed", "GET", lab.URL+"/ping?host=127.0.0.1", nil, nil, 200, nil, "x")

	res := callTool(t, NewToolSet(store, "worker").getshellOpenTool(), redteamCtx(rec, false), map[string]any{
		"kind":             "cmd_http",
		"seed_exchange_id": "seed",
		"param":            "host",
		"template":         "127.0.0.1; {{CMD}}",
	})
	if !res.IsError || !strings.Contains(res.Flatten(), "switch is off") {
		t.Fatalf("switch off: %v %q", res.IsError, res.Flatten())
	}
	if lab.count() != 0 || rec.count() != 0 {
		t.Fatalf("requests sent with the switch off: lab=%d rec=%d", lab.count(), rec.count())
	}
}

// --- webshell_http ---

func TestGetShellWebshellUploadExecAndCleanup(t *testing.T) {
	lab := newShellLab(t)
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("seed", "POST", lab.URL+"/upload", nil, nil, 200, nil, "uploaded")

	tsx := NewToolSet(store, "worker")
	ctx := redteamCtx(rec, true)
	open := callTool(t, tsx.getshellOpenTool(), ctx, map[string]any{
		"kind":             "webshell_http",
		"seed_exchange_id": "seed",
		"upload": map[string]any{
			"url": lab.URL + "/upload", "method": "POST", "file_field": "file",
			"filename": "avatar.php", "content_type": "image/jpeg", "lang": "php",
		},
		"shell_url":   lab.URL + "/uploads/avatar.php",
		"shell_param": "cmd",
	})
	if open.IsError {
		t.Fatalf("webshell open failed: %s", open.Flatten())
	}
	var opened struct {
		SessionID int64  `json:"session_id"`
		Verified  bool   `json:"verified"`
		Verdict   string `json:"verdict"`
	}
	if err := json.Unmarshal([]byte(open.Flatten()), &opened); err != nil {
		t.Fatalf("open output: %v %q", err, open.Flatten())
	}
	if !opened.Verified || opened.SessionID == 0 || opened.Verdict != MarkerConfirmed {
		t.Fatalf("open = %+v", opened)
	}
	if !lab.hasFile("avatar.php") {
		t.Fatal("the upload did not land")
	}
	exec := callTool(t, tsx.getshellExecTool(), ctx, map[string]any{
		"session_id": opened.SessionID, "command": "id",
	})
	if exec.IsError || !strings.Contains(exec.Flatten(), "uid=33(") {
		t.Fatalf("exec = %v %q", exec.IsError, exec.Flatten())
	}
	closing := callTool(t, tsx.getshellCloseTool(), ctx, map[string]any{
		"session_id": opened.SessionID, "cleanup": true,
	})
	if closing.IsError {
		t.Fatalf("close failed: %s", closing.Flatten())
	}
	if lab.hasFile("avatar.php") {
		t.Fatal("the uploaded shell was not removed")
	}
}

// Task lifecycle: a cmd_http session is closed, a file artifact is reported as a
// residue instead of being claimed as cleaned.
func TestRedteamTaskCleanupSettlesSessions(t *testing.T) {
	store := guardTaskStore(t)
	handle := store.DB()
	if handle == nil {
		t.Fatal("no database handle")
	}
	taskID := "9001"
	base := dbSession(store, taskID, "cmd_http", "active")
	if _, err := handle.CreateRedteamSession(context.Background(), base); err != nil {
		t.Fatalf("create cmd_http session: %v", err)
	}
	file := dbSession(store, taskID, "webshell_http", "active")
	if _, err := handle.CreateRedteamSession(context.Background(), file); err != nil {
		t.Fatalf("create webshell session: %v", err)
	}
	closed, failed, note := RedteamTaskCleanup(context.Background(), handle, taskID, 5*time.Second)
	if closed != 1 || failed != 1 {
		t.Fatalf("cleanup = closed %d failed %d (%s)", closed, failed, note)
	}
	if !strings.Contains(note, "manual removal") {
		t.Fatalf("residue note = %q", note)
	}
	sessions, err := handle.RedteamSessionsByTask(context.Background(), taskID, nil, 10)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, s := range sessions {
		states[s.State+"|"+s.Kind]++
	}
	if states["closed|cmd_http"] != 1 || states["cleanup_failed|webshell_http"] != 1 {
		t.Fatalf("states = %v", states)
	}
}
