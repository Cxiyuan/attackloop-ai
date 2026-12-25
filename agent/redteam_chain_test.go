package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestRedteamChainProfileBypassOpenExecClose is the scripted end-to-end chain: a
// WAF profile, a semantically confirmed bypass, a marker-verified foothold, a
// command executed with output, and a clean close — with the goal gate accepting
// the goal only while the foothold is live.
func TestRedteamChainProfileBypassOpenExecClose(t *testing.T) {
	lab := newShellLab(t)
	store := guardTaskStore(t)
	rec := newRedteamMemoryRecorder()
	rec.seed("benign", "GET", lab.URL+"/search?q=hello", nil, nil, 200, nil, "ok")
	rec.seed("blocked", "GET", lab.URL+"/search?q=1%20UNION%20SELECT", nil, nil, 403, nil,
		"Request blocked by the web application firewall")
	rec.seed("cmdinj", "GET", lab.URL+"/ping?host=127.0.0.1", nil, nil, 200, nil, "no injection here")

	tsx := NewToolSet(store, "worker")
	ctx := redteamCtx(rec, true, store)

	// 1. The profile reads the refusal out of the recorded exchange.
	profiled := callTool(t, tsx.wafProfileTool(), ctx, map[string]any{
		"blocked_exchange_id": "blocked",
		"benign_exchange_id":  "benign",
	})
	if profiled.IsError {
		t.Fatalf("waf_profile: %s", profiled.Flatten())
	}
	var profile struct {
		ProfileID int64  `json:"profile_id"`
		BlockKind string `json:"block_kind"`
	}
	if err := json.Unmarshal([]byte(profiled.Flatten()), &profile); err != nil {
		t.Fatalf("profile output: %v", err)
	}
	if profile.ProfileID == 0 || profile.BlockKind != "status_403" {
		t.Fatalf("profile = %+v", profile)
	}

	// 2. The bypass is only accepted with a semantic verdict.
	bypassed := callTool(t, tsx.wafBypassTool(), ctx, map[string]any{
		"profile_id": profile.ProfileID,
		"mode":       "payload",
		"tampers":    []string{"sqli_comment_split"},
		"verify":     map[string]any{"type": "sqli_boolean", "param": "q", "in": "query"},
	})
	if bypassed.IsError {
		t.Fatalf("waf_bypass: %s", bypassed.Flatten())
	}
	var bypass struct {
		SemanticVerified bool `json:"semantic_verified"`
		RequestsSent     int  `json:"requests_sent"`
	}
	if err := json.Unmarshal([]byte(bypassed.Flatten()), &bypass); err != nil {
		t.Fatalf("bypass output: %v", err)
	}
	if !bypass.SemanticVerified || bypass.RequestsSent == 0 || bypass.RequestsSent > wafBypassMaxRequests {
		t.Fatalf("bypass = %+v", bypass)
	}

	// 3. The foothold is opened only after the marker verified twice.
	opened := callTool(t, tsx.getshellOpenTool(), ctx, map[string]any{
		"kind":             "cmd_http",
		"seed_exchange_id": "cmdinj",
		"param":            "host",
		"in":               "query",
		"template":         "127.0.0.1; {{CMD}}",
	})
	if opened.IsError {
		t.Fatalf("getshell_open: %s", opened.Flatten())
	}
	var foothold struct {
		SessionID  int64 `json:"session_id"`
		Verified   bool  `json:"verified"`
		FootholdID int64 `json:"foothold_fact_id"`
	}
	if err := json.Unmarshal([]byte(opened.Flatten()), &foothold); err != nil {
		t.Fatalf("open output: %v", err)
	}
	if !foothold.Verified || foothold.SessionID == 0 {
		t.Fatalf("open = %+v", foothold)
	}

	// 4. A live foothold proves the goal through the real prove_goal tool, and the
	// foothold fact is validated against the session store rather than its own
	// provenance.
	goal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "Get a shell on the target host"}, "open")
	if reason := tsx.footholdGoalRefusal(ctx, mustNode(t, store, goal)); reason != "" {
		t.Fatalf("a live foothold must prove the goal: %s", reason)
	}
	prove := func(goalID, evidence int64) actoolResult {
		in, _ := json.Marshal(map[string]any{
			"goal_id": strconv.FormatInt(goalID, 10), "evidence_id": strconv.FormatInt(evidence, 10),
			"reason": "marker-verified foothold with a live execute_command capability",
		})
		res, err := tsx.proveGoal().Call(ctx, in, nil)
		if err != nil {
			t.Fatalf("prove_goal: %v", err)
		}
		return actoolResult{IsError: res.IsError, Text: res.Flatten()}
	}
	first := prove(goal, foothold.FootholdID)
	if first.IsError {
		t.Fatalf("prove_goal refused a live foothold: %s", first.Text)
	}
	if !tsx.GoalMet {
		t.Fatal("prove_goal did not mark the goal met")
	}

	// 5. A command really runs and its output comes back.
	exec := callTool(t, tsx.getshellExecTool(), ctx, map[string]any{
		"session_id": foothold.SessionID, "command": "id",
	})
	if exec.IsError || !strings.Contains(exec.Flatten(), "uid=33(") {
		t.Fatalf("getshell_exec: %v %q", exec.IsError, exec.Flatten())
	}

	// 6. Closing removes the foothold; the same fact can no longer prove a goal.
	closed := callTool(t, tsx.getshellCloseTool(), ctx, map[string]any{"session_id": foothold.SessionID})
	if closed.IsError {
		t.Fatalf("getshell_close: %s", closed.Flatten())
	}
	secondGoal := addGuardNode(t, store, db.KindGoal, map[string]any{"text": "Get a shell on the target host"}, "open")
	if reason := tsx.footholdGoalRefusal(ctx, mustNode(t, store, secondGoal)); reason == "" {
		t.Fatal("a closed session must not prove a command-execution goal")
	}
	after := prove(secondGoal, foothold.FootholdID)
	if !after.IsError || !strings.Contains(after.Text, "cannot prove goal") {
		t.Fatalf("prove_goal accepted a closed foothold: %v %s", after.IsError, after.Text)
	}
	if nodeState(t, store, secondGoal) != "open" {
		t.Fatal("a refused proof changed the goal state")
	}
}

// actoolResult is the part of a tool result the chain test inspects.
type actoolResult struct {
	IsError bool
	Text    string
}

// B8: the strict check is keyed on the switch, so a switch that is on while the
// evidence store is broken fails closed instead of falling back to text.
func TestFootholdGoalRefusalFailsClosed(t *testing.T) {
	store := guardTaskStore(t)
	goal := mustNode(t, store, addGuardNode(t, store, db.KindGoal, map[string]any{"text": "Get a shell on the host"}, "open"))
	tsx := NewToolSet(store, "worker")

	// Switch off: the old evidence rules stand, so this check abstains.
	if reason := tsx.footholdGoalRefusal(redteamCtx(nil, false, store), goal); reason != "" {
		t.Fatalf("switch off must not refuse: %s", reason)
	}
	// Switch on, no recorder: every tool fails closed, and so must the goal.
	onNoRecorder := redteamCtx(nil, true, store)
	if reason := tsx.footholdGoalRefusal(onNoRecorder, goal); reason == "" ||
		!strings.Contains(reason, "evidence storage is unavailable") {
		t.Fatalf("switch on without a recorder: %q", reason)
	}
	// Switch on with a recorder but no session: refused for the right reason.
	rec := newRedteamMemoryRecorder()
	if reason := tsx.footholdGoalRefusal(redteamCtx(rec, true, store), goal); reason == "" ||
		!strings.Contains(reason, "no active GetShell session") {
		t.Fatalf("no session: %q", reason)
	}
	// A non-RCE goal is never refused by this check.
	other := mustNode(t, store, addGuardNode(t, store, db.KindGoal, map[string]any{"text": "Audit the login form"}, "open"))
	if reason := tsx.footholdGoalRefusal(redteamCtx(rec, true, store), other); reason != "" {
		t.Fatalf("unrelated goal refused: %s", reason)
	}
	// A goal that asks whether RCE is possible is a question, not a capability.
	question := mustNode(t, store, addGuardNode(t, store, db.KindGoal, map[string]any{"text": "Determine whether RCE is possible"}, "open"))
	if reason := tsx.footholdGoalRefusal(redteamCtx(rec, true, store), question); reason != "" {
		t.Fatalf("question goal refused: %s", reason)
	}
}

func mustNode(t *testing.T, store *db.ExplorationStore, id int64) *db.Node {
	t.Helper()
	n, err := store.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v", id, err)
	}
	return n
}
