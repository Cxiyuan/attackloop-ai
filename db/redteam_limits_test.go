package db

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newRedteamTestDB opens the test database and cleans the red-team tables for the
// given task attribution afterwards.
func newRedteamTestDB(t *testing.T, taskID string) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM redteam_sessions WHERE task_id=$1`, taskID)
		d.Close()
	})
	return d
}

func redteamTestSession(taskID string, expID int64) RedteamSession {
	now := time.Now()
	verified := now
	return RedteamSession{
		TaskID: taskID, ExplorationID: expID, IntentID: 1,
		Kind: RedteamKindCmdHTTP, State: RedteamStateActive,
		Host: "127.0.0.1", URL: "http://127.0.0.1/x", Method: "GET",
		Param: "cmd", Location: "query",
		SeedExchangeID: "seed", AuthExchangeID: "seed",
		MarkerHash: "deadbeef", VerifiedAt: &verified, ExpiresAt: now.Add(time.Hour),
		Cleanup: []byte(`{}`),
	}
}

// The active-session cap is enforced atomically: concurrent inserts cannot both
// pass the check.
func TestCreateRedteamSessionCappedIsAtomic(t *testing.T) {
	taskID := "redteam-cap-test"
	d := newRedteamTestDB(t, taskID)
	_, _ = d.Exec(`DELETE FROM redteam_sessions WHERE task_id=$1`, taskID)
	const limit = 3
	const workers = 12
	var ok, limited int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.CreateRedteamSessionCapped(context.Background(), redteamTestSession(taskID, 1), limit)
			switch {
			case err == nil:
				atomic.AddInt64(&ok, 1)
			case errors.Is(err, ErrRedteamSessionLimit):
				atomic.AddInt64(&limited, 1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != limit {
		t.Fatalf("%d sessions were created, cap is %d (rejected %d)", ok, limit, limited)
	}
	if limited != workers-limit {
		t.Fatalf("rejected = %d, want %d", limited, workers-limit)
	}
}

// The execution cap is enforced atomically too: concurrent reservations cannot
// overrun it, and every reservation is an audited row.
func TestReserveRedteamExecIsAtomic(t *testing.T) {
	taskID := "redteam-exec-test"
	d := newRedteamTestDB(t, taskID)
	sessionID, err := d.CreateRedteamSession(context.Background(), redteamTestSession(taskID, 1))
	if err != nil {
		t.Fatal(err)
	}
	const limit = 5
	const workers = 15
	var ok, limited int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.ReserveRedteamExec(context.Background(), sessionID, taskID, 1, "id", limit)
			switch {
			case err == nil:
				atomic.AddInt64(&ok, 1)
			case errors.Is(err, ErrRedteamExecLimit):
				atomic.AddInt64(&limited, 1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != limit {
		t.Fatalf("%d reservations succeeded, cap is %d", ok, limit)
	}
	used, err := d.CountRedteamSessionActions(context.Background(), sessionID, RedteamActionExec)
	if err != nil {
		t.Fatal(err)
	}
	if used != limit {
		t.Fatalf("audited rows = %d, want %d: every reservation must be a row", used, limit)
	}
}
