package agent

import (
	"context"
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
