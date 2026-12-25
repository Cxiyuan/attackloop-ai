package agent

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// redteamPromptContext is what the prompt blocks need to decide whether to
// appear. It reads the same live runtime the tools read, so the text and the
// tools can never disagree.
type redteamPromptContext struct {
	enabled bool
}

// workerRedteamPrompt / plannerRedteamPrompt return the code-owned block for
// each role, or "" when red-team exploitation is not enabled for this run.
func workerRedteamPrompt(ctx context.Context) string {
	return workerRedteamBlock(RedteamEnabledFrom(ctx))
}

func plannerRedteamPrompt(ctx context.Context) string {
	return plannerRedteamBlock(RedteamEnabledFrom(ctx))
}

// workerRedteamBlock is the worker's red-team section. It is code-owned and
// cannot be edited through the prompt store. When red-team exploitation is off
// it is the empty string, so nothing about the capability is even named.
func workerRedteamBlock(enabled bool) string {
	if !enabled {
		return ""
	}
	return "\n\n**Red-team exploitation (WAF bypass and GetShell)**:\n" +
		"- WAF: first `waf_profile` on a recorded exchange that was refused, so the block kind and vendor hints are read from the actual response. Then `waf_bypass`. A response that merely differs from the blocked one is a **candidate**, not a bypass: only `semantic_verified=true` from a semantic oracle is evidence. 响应不同 ≠ 绕过. On `rate_limited`, back off; never loop payload variants through curl.\n" +
		"- GetShell: `getshell_open` verifies with a command marker before it opens anything. Prefer `kind=cmd_http` on a confirmed command injection; `kind=webshell_http` only when an upload is already confirmed to land in an executable location. A reflected input is `reflected_only` and never a shell.\n" +
		"- `getshell_exec` runs one bounded command on the opened session. Destructive, persistence, privilege-escalation and outbound-exfiltration commands are refused before anything is sent; use `ask_operator` for those instead of trying to work around the refusal.\n" +
		"- `getshell_close` 清理 (cleans up). Always close a session you opened: a live session is state on the target. Cleanup failures are reported to the operator.\n" +
		"- Scope: only the task's declared hosts. Never use Bash, curl or a custom script to reach a target host outside the scope, and never bypass the tool gate.\n"
}

// plannerRedteamBlock is the planner's red-team section. The planner gets
// perception and dispatch guidance, never the execution tools.
func plannerRedteamBlock(enabled bool) string {
	if !enabled {
		return ""
	}
	return "\n\n**Red-team exploitation (WAF bypass and GetShell)**:\n" +
		"- When `redteam.waf_profiles` in the situation lists a host whose block_kind is not `none`, or a `gate_constant` fact holds a 403/406/200-block, dispatch one worker intent whose summary names `waf_bypass` and cite the profile fact id, the host, the route key and the suggested variant families. Do not ask for payload sweeps through Bash.\n" +
		"- When `redteam.footholds` lists an active session, use it to advance the goal instead of opening another one.\n" +
		"- When a fact confirms an upload into an executable location or a command-injection sink, dispatch a single serial `getshell_open` intent; do not split the exploitation chain across parallel intents.\n" +
		"- A bypass candidate, a successful upload or a reflected parameter is **never** proof of execution. Only a verified foothold with a live `execute_command` capability proves a getshell/RCE goal.\n"
}

// redteamOverview is the compact perception block for the planner and for
// graph_overview. It carries no tokens, no command text and no response bodies.
func redteamOverview(ctx context.Context, tsx *ToolSet) map[string]any {
	if tsx == nil || tsx.ts == nil || !RedteamEnabledFrom(ctx) {
		return nil
	}
	out := map[string]any{}
	if profiles := redteamProfileOverview(tsx); len(profiles) > 0 {
		out["waf_profiles"] = profiles
	}
	if footholds := redteamFootholdOverview(tsx); len(footholds) > 0 {
		out["footholds"] = footholds
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// redteamProfileOverview lists the newest profile per host+route.
func redteamProfileOverview(tsx *ToolSet) []map[string]any {
	nodes, err := tsx.ts.FactsBySubtype(db.FactSubtypeWAFProfile)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]map[string]any, 0, 8)
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		var p struct {
			Host        string   `json:"host"`
			RouteKey    string   `json:"route_key"`
			BlockKind   string   `json:"block_kind"`
			VendorHints []string `json:"vendor_hints"`
			Confidence  string   `json:"confidence"`
			ObservedAt  string   `json:"observed_at"`
			ExpiresAt   string   `json:"expires_at"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil || strings.TrimSpace(p.Host) == "" {
			continue
		}
		key := strings.ToLower(p.Host) + " " + p.RouteKey
		if seen[key] {
			continue
		}
		seen[key] = true
		entry := map[string]any{
			"id": n.ID, "host": p.Host, "route_key": p.RouteKey,
			"block_kind": p.BlockKind, "confidence": p.Confidence,
			"observed_at": p.ObservedAt, "expires_at": p.ExpiresAt,
		}
		if len(p.VendorHints) > 0 {
			entry["vendor_hints"] = p.VendorHints
		}
		out = append(out, entry)
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// redteamFootholdOverview lists the newest foothold fact per session.
func redteamFootholdOverview(tsx *ToolSet) []map[string]any {
	nodes, err := tsx.ts.FactsBySubtype(db.FactSubtypeFoothold)
	if err != nil || len(nodes) == 0 {
		return nil
	}
	seen := map[int64]bool{}
	out := make([]map[string]any, 0, 8)
	for _, n := range nodes {
		var p struct {
			SessionID  int64  `json:"session_id"`
			Kind       string `json:"kind"`
			State      string `json:"state"`
			Host       string `json:"host"`
			VerifiedAt string `json:"verified_at"`
			ExpiresAt  string `json:"expires_at"`
			LastUsedAt string `json:"last_used_at"`
		}
		if err := json.Unmarshal(n.Payload, &p); err != nil || p.SessionID <= 0 {
			continue
		}
		if seen[p.SessionID] {
			continue
		}
		seen[p.SessionID] = true
		out = append(out, map[string]any{
			"id": n.ID, "session_id": p.SessionID, "kind": p.Kind, "state": p.State,
			"host": p.Host, "verified_at": p.VerifiedAt, "expires_at": p.ExpiresAt,
			"last_used_at": p.LastUsedAt,
		})
		if len(out) >= 8 {
			break
		}
	}
	return out
}

// redteamSituationalBlock renders the redteam overview for the planner round
// message. Empty when red-team exploitation is off or nothing was seen.
func redteamSituationalBlock(ctx context.Context, tsx *ToolSet) string {
	data := redteamOverview(ctx, tsx)
	if len(data) == 0 {
		return ""
	}
	b, err := json.Marshal(data)
	if err != nil {
		return ""
	}
	return "\n\n[Red-team state (code-owned; facts written by the red-team tools; no tokens, command text or response bodies)]: " + string(b)
}

// redteamFootholdFactPayload is the payload written for a foothold fact. It never
// carries a token, a command or a response body.
type redteamFootholdFactPayload struct {
	Subtype    string   `json:"subtype"`
	SessionID  int64    `json:"session_id"`
	Kind       string   `json:"kind"`
	State      string   `json:"state"`
	Host       string   `json:"host"`
	URL        string   `json:"url"`
	Verified   bool     `json:"verified"`
	VerifiedAt string   `json:"verified_at,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
	MarkerHash string   `json:"marker_hash"`
	EvidenceID []string `json:"evidence_ids"`
	Cleanup    string   `json:"cleanup_status,omitempty"`
}

// redteamNowRFC3339 formats a timestamp for a fact payload.
func redteamNowRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
