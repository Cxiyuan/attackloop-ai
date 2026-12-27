package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// The foothold overview reports the session ROW, not the fact payload: a fact is the
// record of a verification, so a crash between the state write and the closing record
// (or a closing record that could not be written) must not make a closed session look
// active to the planner.
func TestRedteamFootholdOverviewUsesTheSessionRow(t *testing.T) {
	store := guardTaskStore(t)
	handle := store.DB()
	taskID := redteamTaskID(store)
	now := time.Now()

	// 1. The row is closed while a live fact still says active: the row wins.
	closed := dbSession(store, taskID, db.RedteamKindCmdHTTP, db.RedteamStateClosed)
	closed.VerifiedAt = &now
	closedID, err := handle.CreateRedteamSession(context.Background(), closed)
	if err != nil {
		t.Fatalf("create closed session: %v", err)
	}
	addGuardNode(t, store, db.KindFact, map[string]any{
		"subtype": db.FactSubtypeFoothold, "session_id": closedID, "kind": db.RedteamKindWebshellHTTP,
		"state": db.RedteamStateActive, "host": "10.9.9.9",
	}, "confirmed")

	// 2. A live session with a live fact stays active.
	active := dbSession(store, taskID, db.RedteamKindCmdHTTP, db.RedteamStateActive)
	active.VerifiedAt = &now
	activeID, err := handle.CreateRedteamSession(context.Background(), active)
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}
	addGuardNode(t, store, db.KindFact, map[string]any{
		"subtype": db.FactSubtypeFoothold, "session_id": activeID, "kind": db.RedteamKindCmdHTTP,
		"state": db.RedteamStateActive, "host": "127.0.0.1",
	}, "confirmed")

	// 3. A fact that names a session which does not exist is not reported at all.
	const missing = int64(987654321)
	addGuardNode(t, store, db.KindFact, map[string]any{
		"subtype": db.FactSubtypeFoothold, "session_id": missing, "kind": db.RedteamKindCmdHTTP,
		"state": db.RedteamStateActive, "host": "127.0.0.1",
	}, "confirmed")

	entries := redteamFootholdOverview(NewToolSet(store, "worker"))
	byID := map[int64]map[string]any{}
	for _, entry := range entries {
		id, ok := entry["session_id"].(int64)
		if !ok {
			t.Fatalf("entry without a session id: %+v", entry)
		}
		byID[id] = entry
	}
	if len(byID) > 8 {
		t.Fatalf("the overview lists %d sessions, the cap is 8", len(byID))
	}
	if _, ok := byID[missing]; ok {
		t.Fatal("a fact whose session row does not exist was reported")
	}

	closedEntry, ok := byID[closedID]
	if !ok {
		t.Fatalf("the closed session is missing from the overview: %+v", entries)
	}
	if state, _ := closedEntry["state"].(string); state != db.RedteamStateClosed {
		t.Fatalf("state = %q, want closed (the fact payload says active)", state)
	}
	// host and kind come from the row too, not from the fact payload.
	if host, _ := closedEntry["host"].(string); host != "127.0.0.1" {
		t.Fatalf("host = %q, want the row's host", host)
	}
	if kind, _ := closedEntry["kind"].(string); kind != db.RedteamKindCmdHTTP {
		t.Fatalf("kind = %q, want the row's kind", kind)
	}
	if expires, _ := closedEntry["expires_at"].(string); expires == "" {
		t.Fatal("the closed entry has no expiry")
	}

	activeEntry, ok := byID[activeID]
	if !ok {
		t.Fatalf("the live session is missing from the overview: %+v", entries)
	}
	if state, _ := activeEntry["state"].(string); state != db.RedteamStateActive {
		t.Fatalf("live session state = %q, want active", state)
	}
}

// A session whose row cannot be read is reported nowhere, no matter how many live
// facts name it: the overview never falls back to the fact payload, so fail-closed
// cannot be talked out of by a duplicate verification record.
func TestRedteamFootholdOverviewUnreadableSessionIsNeverReported(t *testing.T) {
	store := guardTaskStore(t)
	const missing = int64(987654321)
	for _, host := range []string{"10.9.9.9", "10.9.9.10"} {
		addGuardNode(t, store, db.KindFact, map[string]any{
			"subtype": db.FactSubtypeFoothold, "session_id": missing, "kind": db.RedteamKindCmdHTTP,
			"state": db.RedteamStateActive, "host": host,
		}, "confirmed")
	}

	entries := redteamFootholdOverview(NewToolSet(store, "worker"))
	if len(entries) != 0 {
		t.Fatalf("facts without a session row produced %d overview entries: %+v", len(entries), entries)
	}
}

// Duplicate live facts for the same session collapse into one entry, and the entry
// keeps reporting the row's state rather than the fact's.
func TestRedteamFootholdOverviewDedupesLiveFactsPerSession(t *testing.T) {
	store := guardTaskStore(t)
	handle := store.DB()
	taskID := redteamTaskID(store)

	sess := dbSession(store, taskID, db.RedteamKindCmdHTTP, db.RedteamStateActive)
	sessionID, err := handle.CreateRedteamSession(context.Background(), sess)
	if err != nil {
		t.Fatalf("create active session: %v", err)
	}
	for _, host := range []string{"10.1.1.1", "10.1.1.2"} {
		addGuardNode(t, store, db.KindFact, map[string]any{
			"subtype": db.FactSubtypeFoothold, "session_id": sessionID, "kind": db.RedteamKindWebshellHTTP,
			"state": db.RedteamStateActive, "host": host,
		}, "confirmed")
	}

	entries := redteamFootholdOverview(NewToolSet(store, "worker"))
	var matched []map[string]any
	for _, entry := range entries {
		if id, ok := entry["session_id"].(int64); ok && id == sessionID {
			matched = append(matched, entry)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("the session is listed %d times, want once: %+v", len(matched), entries)
	}
	if state, _ := matched[0]["state"].(string); state != db.RedteamStateActive {
		t.Fatalf("state = %q, want active", state)
	}
	// host and kind still come from the row, not from the newest fact.
	if host, _ := matched[0]["host"].(string); host != "127.0.0.1" {
		t.Fatalf("host = %q, want the row's host", host)
	}
}

// A transient read failure must not consume the session's one slot: the session is only
// "seen" once it has been reported, so the next live fact for the same session is tried
// again and the row still wins. An implementation that marks a session seen before the
// read returns zero entries here.
func TestRedteamFootholdOverviewRetriesAfterATransientReadFailure(t *testing.T) {
	store := guardTaskStore(t)
	handle := store.DB()
	taskID := redteamTaskID(store)
	now := time.Now()

	sess := dbSession(store, taskID, db.RedteamKindCmdHTTP, db.RedteamStateActive)
	sess.Host = "row.example.test"
	sess.VerifiedAt = &now
	id, err := handle.CreateRedteamSession(context.Background(), sess)
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// Two live facts for one session: whichever one is read first hits the injected
	// failure, and the other must still produce the single entry.
	for i := 0; i < 2; i++ {
		addGuardNode(t, store, db.KindFact, map[string]any{
			"subtype": db.FactSubtypeFoothold, "session_id": id, "kind": db.RedteamKindWebshellHTTP,
			"state": db.RedteamStateActive, "host": "fact.example.test",
		}, "confirmed")
	}

	before := redteamEvidenceHooks
	t.Cleanup(func() { redteamEvidenceHooks = before })
	calls := 0
	redteamEvidenceHooks.FootholdSessionRead = func(ctx context.Context, sessionID int64) (*db.RedteamSession, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("injected transient read failure")
		}
		return handle.GetRedteamSession(ctx, sessionID)
	}

	entries := redteamFootholdOverview(NewToolSet(store, "worker"))
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want exactly 1 (a transient failure must not consume the slot): %+v", len(entries), entries)
	}
	if calls < 2 {
		t.Fatalf("the session was read %d times, want it retried through the second fact", calls)
	}
	entry := entries[0]
	if got, _ := entry["session_id"].(int64); got != id {
		t.Fatalf("session_id = %d, want %d", got, id)
	}
	if state, _ := entry["state"].(string); state != db.RedteamStateActive {
		t.Fatalf("state = %q, want active", state)
	}
	if host, _ := entry["host"].(string); host != "row.example.test" {
		t.Fatalf("host = %q, want the row's host", host)
	}
}
