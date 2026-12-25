package agent

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/wire"
	actool "github.com/Autumn-27/norma/tool"
)

// RedteamRuntime resolves the live red-team exploitation switch and the
// task-level evidence recorder for the WAF-bypass and GetShell tools.
//
// It is deliberately separate from WireRuntime. Wire tools are gated on global
// traffic capture; red-team evidence is written per task for an explicitly
// enabled operator switch, so the tools keep working while traffic capture is
// off. A nil runtime, a disabled switch or a nil recorder all fail closed and
// send no target request.
type RedteamRuntime interface {
	Enabled() bool
	Recorder() WireRecorder
	// UpstreamProxy returns the operator's global egress proxy for target
	// traffic ("" = direct). Red-team requests use it even while global traffic
	// capture is off, so a run never silently bypasses the configured egress path.
	UpstreamProxy() string
}

type redteamRuntimeKey struct{}

// WithRedteamRuntime attaches the live red-team resolver to ctx.
func WithRedteamRuntime(ctx context.Context, rt RedteamRuntime) context.Context {
	return context.WithValue(ctx, redteamRuntimeKey{}, rt)
}

// withRedteamWireContext attaches the red-team runtime and, when the operator
// configured one, the global egress proxy for the run's wire client. It is the
// single place both are bound, so a red-team request and the harness's other
// wire tools can never disagree about the egress route.
func withRedteamWireContext(ctx context.Context, rt RedteamRuntime) context.Context {
	if rt == nil {
		return ctx
	}
	ctx = WithRedteamRuntime(ctx, rt)
	return WithWireUpstreamProxy(ctx, rt.UpstreamProxy())
}

// RedteamRuntimeFrom returns the red-team resolver attached to ctx, if any.
func RedteamRuntimeFrom(ctx context.Context) RedteamRuntime {
	if ctx == nil {
		return nil
	}
	rt, _ := ctx.Value(redteamRuntimeKey{}).(RedteamRuntime)
	return rt
}

// RedteamEnabledFrom reports whether red-team exploitation is usable for this
// run: a runtime is attached, the operator switch is on and evidence storage is
// available. Every other combination is false.
func RedteamEnabledFrom(ctx context.Context) bool {
	rt := RedteamRuntimeFrom(ctx)
	if rt == nil || !rt.Enabled() {
		return false
	}
	return rt.Recorder() != nil
}

// redteamGate is the fail-closed entry check every red-team tool runs before it
// sends anything. It returns the task evidence recorder, or an error naming why
// the call is refused. The message tells the model not to work around the gate
// with Bash or curl.
func redteamGate(ctx context.Context, toolName string) (WireRecorder, error) {
	rt := RedteamRuntimeFrom(ctx)
	if rt == nil {
		return nil, fmt.Errorf("%s is unavailable: red-team exploitation is not configured for this run", toolName)
	}
	if !rt.Enabled() {
		return nil, fmt.Errorf("%s refused: the red-team exploitation switch is off (operator setting redteam_exploitation_enabled). Do not retry this with Bash or curl; the operator has to enable it", toolName)
	}
	rec := rt.Recorder()
	if rec == nil {
		return nil, fmt.Errorf("%s refused: task evidence storage is unavailable, so nothing this tool did could be recorded", toolName)
	}
	return rec, nil
}

// recordRedteamExchange stores one exchange through the red-team task recorder.
// It mirrors recordWireExchange but never depends on the global traffic switch.
func recordRedteamExchange(ctx context.Context, rec WireRecorder, req wire.RawHTTPRequest, res wire.RawHTTPResult, failure string) (string, error) {
	if rec == nil {
		return "", errors.New("red-team evidence recorder is not configured for this run")
	}
	return recordWireExchangeTo(ctx, rec, req, res, failure)
}

// redteamAccessReader is the traffic side the red-team tools read recorded
// exchanges from. The task recorder implements it; a stub does not.
func redteamAccessReader(rec WireRecorder) (accessExchangeReader, error) {
	reader, ok := rec.(accessExchangeReader)
	if !ok {
		return nil, errors.New("task evidence storage cannot read recorded exchanges")
	}
	return reader, nil
}

// withRedteamTools appends the red-team tools to a run's tool list. It is a
// no-op unless red-team exploitation is enabled for the run, so a disabled
// switch never even advertises the tools.
//
// worker=true adds the execution tools (waf_bypass, getshell_open, getshell_exec,
// getshell_close). worker=false adds only the read-only perception tools
// (waf_profile_list, getshell_list). The main agent and chat never get either.
func withRedteamTools(ctx context.Context, tsx *ToolSet, tools []actool.CoreTool, worker bool) []actool.CoreTool {
	if !RedteamEnabledFrom(ctx) {
		return tools
	}
	if !worker {
		return append(tools, tsx.wafProfileListTool(), tsx.getshellListTool())
	}
	return append(tools,
		tsx.wafProfileTool(), tsx.wafBypassTool(),
		tsx.getshellOpenTool(), tsx.getshellExecTool(), tsx.getshellCloseTool(), tsx.getshellListTool())
}

// Redteam tool names. Kept as constants so prompt text, tests and the tool
// registry cannot drift apart.
const (
	toolWAFProfile     = "waf_profile"
	toolWAFProfileList = "waf_profile_list"
	toolWAFBypass      = "waf_bypass"
	toolGetShellOpen   = "getshell_open"
	toolGetShellExec   = "getshell_exec"
	toolGetShellClose  = "getshell_close"
	toolGetShellList   = "getshell_list"
)

// redteamToolNames is every tool name the switch can add to a run.
var redteamToolNames = []string{
	toolWAFProfile, toolWAFProfileList, toolWAFBypass,
	toolGetShellOpen, toolGetShellExec, toolGetShellClose, toolGetShellList,
}

// redteamExecToolNames is the subset a worker gets; a planner must never hold
// these.
var redteamExecToolNames = []string{
	toolWAFProfile, toolWAFBypass, toolGetShellOpen, toolGetShellExec, toolGetShellClose,
}

// redteamTask returns the task attribution string for tool bookkeeping.
func redteamTask(ctx context.Context) string {
	return strings.TrimSpace(wireTaskID(ctx))
}

// redteamIntent returns the running intent id (0 when unknown).
func redteamIntent(ctx context.Context) int64 {
	return RunInfoFrom(ctx).IntentID
}
