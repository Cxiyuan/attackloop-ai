package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// redteamLifecycleSession builds one active session row for the archive/delete
// fixtures. taskID is the server task id, expID its exploration.
func redteamLifecycleSession(taskID string, expID int64, kind string) db.RedteamSession {
	now := time.Now()
	verified := now
	return db.RedteamSession{
		TaskID: taskID, ExplorationID: expID, IntentID: 7,
		Kind: kind, State: db.RedteamStateActive,
		Host: "127.0.0.1", URL: "http://127.0.0.1/x", Method: "GET",
		Param: "cmd", Location: "query",
		SeedExchangeID: "seed", AuthExchangeID: "seed",
		MarkerHash: "deadbeef", VerifiedAt: &verified, ExpiresAt: now.Add(time.Hour),
		Cleanup: []byte(`{}`),
	}
}

// redteamSessionRows counts the session rows still stored for a task.
func redteamSessionRows(t *testing.T, s *Server, taskID string) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM redteam_sessions WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	return n
}

// redteamResidueLogged reports whether the settlement wrote an operator-visible
// residue note for the task into the server log.
func redteamResidueLogged(t *testing.T, s *Server, taskID string) bool {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(
		`SELECT count(*) FROM server_logs WHERE tag='redteam' AND text LIKE '%'||$1||'%' AND text LIKE '%getshell residue%'`,
		taskID).Scan(&n); err != nil {
		t.Fatalf("count residue logs: %v", err)
	}
	return n > 0
}

// Deleting a task must settle its GetShell sessions before the data is removed:
// a cmd_http session closes (no artifact), a webshell session cannot be cleaned
// without a traffic store and leaves a residue note the operator can see.
func TestDeleteTaskSettlesRedteamSessions(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	client := &recordingSandboxClient{}
	s.sandboxClient = client
	s.engine.SetSandbox(client, sandbox.ModeRequired, "")
	s.chatBusy = map[string]bool{}
	s.chatCancel = map[string]context.CancelCauseFunc{}

	expID := task.ExpID
	cmd := redteamLifecycleSession(task.ID, expID, db.RedteamKindCmdHTTP)
	file := redteamLifecycleSession(task.ID, expID, db.RedteamKindWebshellHTTP)
	if _, err := s.m.pg.CreateRedteamSession(context.Background(), cmd); err != nil {
		t.Fatalf("create cmd_http session: %v", err)
	}
	if _, err := s.m.pg.CreateRedteamSession(context.Background(), file); err != nil {
		t.Fatalf("create webshell session: %v", err)
	}
	if n := redteamSessionRows(t, s, task.ID); n != 2 {
		t.Fatalf("fixture sessions = %d, want 2", n)
	}

	req := httptest.NewRequest(http.MethodDelete, "/api/tasks/"+task.ID, strings.NewReader(`{"delete_files":true}`))
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.pgDeleteTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete: HTTP %d %s", rec.Code, rec.Body.String())
	}
	// The settlement ran before the rows were dropped: the webshell residue is in
	// the operator log and names the session.
	if !redteamResidueLogged(t, s, task.ID) {
		t.Fatal("no residue note was written for the webshell session")
	}
	// The deleted task leaves no orphan session rows behind.
	if n := redteamSessionRows(t, s, task.ID); n != 0 {
		t.Fatalf("orphan session rows after delete: %d", n)
	}
}

// Archiving removes the live task rows too, so the same settlement runs first.
func TestArchiveTaskSettlesRedteamSessions(t *testing.T) {
	s, task, id, _ := newArchiveSandboxFixture(t)
	client := &archiveSandboxClient{deleteFn: func(context.Context, string) error { return nil }}
	s.sandboxClient = client
	if _, err := s.m.pg.CreateRedteamSession(context.Background(),
		redteamLifecycleSession(task.ID, task.ExpID, db.RedteamKindWebshellHTTP)); err != nil {
		t.Fatalf("create webshell session: %v", err)
	}
	if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive: %v", err)
	}
	if !redteamResidueLogged(t, s, task.ID) {
		t.Fatal("no residue note was written for the archived task's webshell session")
	}
	if n := redteamSessionRows(t, s, task.ID); n != 0 {
		t.Fatalf("orphan session rows after archive: %d", n)
	}
}

// Turning the exploitation switch off settles every active session, because the
// tools that could close one are gone from that moment.
func TestSwitchOffSettlesEveryActiveSession(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	s.sandboxClient = &recordingSandboxClient{}
	s.engine.SetSandbox(s.sandboxClient, sandbox.ModeRequired, "")
	if _, err := s.m.pg.CreateRedteamSession(context.Background(),
		redteamLifecycleSession(task.ID, task.ExpID, db.RedteamKindWebshellHTTP)); err != nil {
		t.Fatalf("create webshell session: %v", err)
	}
	s.redteamShutdownSettlement()
	if !redteamResidueLogged(t, s, task.ID) {
		t.Fatal("switch-off did not record the webshell residue")
	}
	// The background settlement announces itself and its result in the operator log.
	for _, want := range []string{"switch off: settling every active GetShell session", "settled "} {
		var n int
		if err := s.m.pg.QueryRow(
			`SELECT count(*) FROM server_logs WHERE tag='redteam' AND text LIKE '%'||$1||'%'`, want).Scan(&n); err != nil {
			t.Fatalf("count log lines: %v", err)
		}
		if n == 0 {
			t.Fatalf("no operator log line matching %q", want)
		}
	}
	// The rows stay (the task still exists) but no session is active any more.
	sessions, err := s.m.pg.RedteamSessionsByTask(context.Background(), task.ID, []string{db.RedteamStateActive}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("switch-off left %d active sessions", len(sessions))
	}
}

// R4-M6 / N6: the switch-off settlement is started by putSettings and announces
// itself in the operator log. The request may still fail afterwards (the agent
// rebuild needs a configured LLM), but the settlement must already be running.
func TestSwitchOffThroughSettingsSettlesSessions(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	s.sandboxClient = &recordingSandboxClient{}
	s.engine.SetSandbox(s.sandboxClient, sandbox.ModeRequired, "")
	if _, err := s.m.pg.CreateRedteamSession(context.Background(),
		redteamLifecycleSession(task.ID, task.ExpID, db.RedteamKindWebshellHTTP)); err != nil {
		t.Fatalf("create webshell session: %v", err)
	}

	body := strings.NewReader(`{"redteam_exploitation_enabled": false}`)
	req := httptest.NewRequest(http.MethodPut, "/api/settings", body)
	rec := httptest.NewRecorder()
	s.putSettings(rec, req)
	// 200 with a configured LLM, 500 without one; the settlement runs either way.
	if rec.Code != http.StatusOK && rec.Code != http.StatusInternalServerError {
		t.Fatalf("putSettings: HTTP %d %s", rec.Code, rec.Body.String())
	}

	deadline := time.Now().Add(10 * time.Second)
	for {
		var n int
		if err := s.m.pg.QueryRow(
			`SELECT count(*) FROM server_logs WHERE tag='redteam' AND text LIKE '%switch off%'`).Scan(&n); err != nil {
			t.Fatalf("count log lines: %v", err)
		}
		sessions, err := s.m.pg.RedteamSessionsByTask(context.Background(), task.ID, []string{db.RedteamStateActive}, 10)
		if err != nil {
			t.Fatalf("read sessions: %v", err)
		}
		if n > 0 && len(sessions) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the switch-off settlement did not run: log lines=%d active=%d", n, len(sessions))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// M5: when the settlement budget runs out, the residue must reach the operator log
// and the session table, not only the process log.
func TestRedteamSettleTimeoutResidueReachesTheOperatorLog(t *testing.T) {
	s, task, _, _ := newArchiveSandboxFixture(t)
	s.sandboxClient = &recordingSandboxClient{}
	s.engine.SetSandbox(s.sandboxClient, sandbox.ModeRequired, "")
	for i := 0; i < 2; i++ {
		if _, err := s.m.pg.CreateRedteamSession(context.Background(),
			redteamLifecycleSession(task.ID, task.ExpID, db.RedteamKindWebshellHTTP)); err != nil {
			t.Fatalf("create webshell session %d: %v", i, err)
		}
	}
	before := redteamSettleBudget
	redteamSettleBudget = time.Nanosecond
	t.Cleanup(func() { redteamSettleBudget = before })

	s.redteamSettleTaskBeforeRemoval(context.Background(), task.ID)

	var n int
	if err := s.m.pg.QueryRow(
		`SELECT count(*) FROM server_logs WHERE tag='redteam' AND text LIKE '%getshell residue%' AND text LIKE '%ran out of time%'`).Scan(&n); err != nil {
		t.Fatalf("count log lines: %v", err)
	}
	if n == 0 {
		t.Fatal("the settle-timeout residue never reached the operator log")
	}
	sessions, err := s.m.pg.RedteamSessionsByTask(context.Background(), task.ID, []string{db.RedteamStateCleanupFailed}, 10)
	if err != nil {
		t.Fatalf("read sessions: %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("cleanup_failed sessions = %d, want 2", len(sessions))
	}
	active, err := s.m.pg.RedteamSessionsByTask(context.Background(), task.ID, []string{db.RedteamStateActive}, 10)
	if err != nil {
		t.Fatalf("read sessions: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("%d sessions were left active after a timed-out settlement", len(active))
	}
}
