package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// GetShell session kinds (redteam_sessions.kind).
const (
	RedteamKindCmdHTTP      = "cmd_http"
	RedteamKindWebshellHTTP = "webshell_http"
	RedteamKindOOBBlind     = "oob_blind"
)

// GetShell session states (redteam_sessions.state). An active session is the
// only state getshell_exec accepts; stale means the seed or authentication
// exchange is gone, closed means it was torn down, cleanup_failed means the
// teardown attempt failed and the operator has to look at it.
const (
	RedteamStateActive        = "active"
	RedteamStateStale         = "stale"
	RedteamStateClosed        = "closed"
	RedteamStateCleanupFailed = "cleanup_failed"
)

// RedteamSessionActions (redteam_session_actions.action).
const (
	RedteamActionOpen    = "open"
	RedteamActionExec    = "exec"
	RedteamActionUpload  = "upload"
	RedteamActionDown    = "download"
	RedteamActionClose   = "close"
	RedteamActionCleanup = "cleanup"
)

// RedteamSessionLimits bounds one task's red-team footprint. They are enforced
// by the tools before anything is sent; the repository only reports counts.
const (
	MaxActiveRedteamSessions = 8
	MaxRedteamExecPerSession = 100
	MaxRedteamOutputBytes    = 64 * 1024
	MaxRedteamCommandBytes   = 1024
	RedteamExecTimeout       = 30 * time.Second
	RedteamSessionTTLDefault = 30 * time.Minute
	RedteamSessionTTLMax     = 2 * time.Hour
)

// RedteamSession is one target-bound foothold. It never carries credential
// material: the traffic store keeps the bytes of seed_exchange_id.
type RedteamSession struct {
	ID               int64           `json:"id"`
	TaskID           string          `json:"task_id"`
	ExplorationID    int64           `json:"exploration_id"`
	IntentID         int64           `json:"intent_id,omitempty"`
	Kind             string          `json:"kind"`
	State            string          `json:"state"`
	Host             string          `json:"host"`
	URL              string          `json:"url"`
	Method           string          `json:"method"`
	Param            string          `json:"param,omitempty"`
	Location         string          `json:"location,omitempty"`
	RenderTemplate   string          `json:"render_template,omitempty"`
	SeedExchangeID   string          `json:"seed_exchange_id"`
	AuthExchangeID   string          `json:"auth_exchange_id,omitempty"`
	MarkerHash       string          `json:"marker_hash"`
	VerifiedAt       *time.Time      `json:"verified_at,omitempty"`
	LastUsedAt       *time.Time      `json:"last_used_at,omitempty"`
	ExpiresAt        time.Time       `json:"expires_at"`
	Cleanup          json.RawMessage `json:"cleanup"`
	EvidenceIDs      []string        `json:"evidence_ids"`
	CapabilityNodeID int64           `json:"capability_node_id,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	UpdatedAt        time.Time       `json:"updated_at"`
}

// RedteamSessionAction is one audit row for a session. Only digests and lengths
// of the command and the output are stored.
type RedteamSessionAction struct {
	ID            int64     `json:"id"`
	SessionID     int64     `json:"session_id"`
	TaskID        string    `json:"task_id"`
	IntentID      int64     `json:"intent_id,omitempty"`
	Action        string    `json:"action"`
	CommandSHA256 string    `json:"command_sha256,omitempty"`
	CommandLen    int       `json:"command_len,omitempty"`
	OutputSHA256  string    `json:"output_sha256,omitempty"`
	OutputLen     int       `json:"output_len,omitempty"`
	Status        string    `json:"status"`
	ExchangeIDs   []string  `json:"exchange_ids"`
	CreatedAt     time.Time `json:"created_at"`
}

// redteamEvidenceSep joins evidence_ids for transport. Exchange ids are
// "<unix>-<seq>", so a comma cannot occur inside one.
const redteamEvidenceSep = ","

// redteamSessionCols flattens text[] columns to text: the pgx stdlib driver has
// no database/sql Scan target for arrays (see db/skill_usage.go), so reading
// evidence_ids as []string would fail on every row.
const redteamSessionCols = `id, task_id, exploration_id, COALESCE(intent_id,0), kind, state, host, url, method,
COALESCE(param,''), COALESCE(location,''), COALESCE(render_template,''), seed_exchange_id, COALESCE(auth_exchange_id,''), marker_hash,
verified_at, last_used_at, expires_at, cleanup, COALESCE(array_to_string(evidence_ids, ','), ''), COALESCE(capability_node_id,0), created_at, updated_at`

func scanRedteamSession(rows *sql.Rows) (*RedteamSession, error) {
	var (
		s              RedteamSession
		verified       sql.NullTime
		lastUsed       sql.NullTime
		cleanup        []byte
		evidenceIDs    string
		capabilityNode sql.NullInt64
	)
	if err := rows.Scan(&s.ID, &s.TaskID, &s.ExplorationID, &s.IntentID, &s.Kind, &s.State, &s.Host, &s.URL,
		&s.Method, &s.Param, &s.Location, &s.RenderTemplate, &s.SeedExchangeID, &s.AuthExchangeID, &s.MarkerHash,
		&verified, &lastUsed, &s.ExpiresAt, &cleanup, &evidenceIDs, &capabilityNode, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return nil, err
	}
	if verified.Valid {
		t := verified.Time
		s.VerifiedAt = &t
	}
	if lastUsed.Valid {
		t := lastUsed.Time
		s.LastUsedAt = &t
	}
	if capabilityNode.Valid {
		s.CapabilityNodeID = capabilityNode.Int64
	}
	if len(cleanup) > 0 {
		s.Cleanup = json.RawMessage(cleanup)
	}
	s.EvidenceIDs = splitRedteamEvidence(evidenceIDs)
	return &s, nil
}

// joinRedteamEvidence flattens ids for a text[] parameter.
func joinRedteamEvidence(ids []string) string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			out = append(out, id)
		}
	}
	return strings.Join(out, redteamEvidenceSep)
}

// splitRedteamEvidence parses the flattened form; an empty value is an empty
// slice, never nil, so callers can serialise it without a special case.
func splitRedteamEvidence(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []string{}
	}
	parts := strings.Split(raw, redteamEvidenceSep)
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// CreateRedteamSession inserts one verified session and returns its id.
func (d *DB) CreateRedteamSession(ctx context.Context, s RedteamSession) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	return insertRedteamSession(ctx, d, s)
}

// Redteam session/execution limit errors. They are returned by the atomic
// reserve helpers, so a caller can tell "the cap is reached" from a database
// failure.
var (
	ErrRedteamSessionLimit = errors.New("active session limit reached")
	ErrRedteamExecLimit    = errors.New("execution limit reached")
)

// CreateRedteamSessionCapped inserts one session only if the task is still below
// its active-session cap. The count and the insert share one transaction and a
// per-task advisory lock, so two concurrent workers cannot both pass the check.
func (d *DB) CreateRedteamSessionCapped(ctx context.Context, s RedteamSession, maxActive int) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	if maxActive <= 0 {
		maxActive = MaxActiveRedteamSessions
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`,
		"redteam-sessions:"+strings.TrimSpace(s.TaskID)); err != nil {
		return 0, err
	}
	var active int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM redteam_sessions WHERE task_id=$1 AND state='active'`,
		strings.TrimSpace(s.TaskID)).Scan(&active); err != nil {
		return 0, err
	}
	if active >= maxActive {
		return 0, ErrRedteamSessionLimit
	}
	id, err := insertRedteamSession(ctx, tx, s)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// redteamQueryer is the shared surface of *sql.DB and *sql.Tx.
type redteamQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func insertRedteamSession(ctx context.Context, q redteamQueryer, s RedteamSession) (int64, error) {
	cleanup := s.Cleanup
	if len(cleanup) == 0 {
		cleanup = json.RawMessage(`{}`)
	}
	if !json.Valid(cleanup) {
		return 0, errors.New("cleanup payload is not JSON")
	}
	evidence := s.EvidenceIDs
	if evidence == nil {
		evidence = []string{}
	}
	var intent any
	if s.IntentID > 0 {
		intent = s.IntentID
	}
	var capability any
	if s.CapabilityNodeID > 0 {
		capability = s.CapabilityNodeID
	}
	var id int64
	err := q.QueryRowContext(ctx, `INSERT INTO redteam_sessions
(task_id, exploration_id, intent_id, kind, state, host, url, method, param, location, render_template,
 seed_exchange_id, auth_exchange_id, marker_hash, verified_at, last_used_at, expires_at,
 cleanup, evidence_ids, capability_node_id)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,
       CASE WHEN $19 = '' THEN '{}'::text[] ELSE string_to_array($19, ',') END, $20)
RETURNING id`,
		s.TaskID, s.ExplorationID, intent, s.Kind, s.State, s.Host, s.URL, s.Method, s.Param, s.Location,
		s.RenderTemplate, s.SeedExchangeID, s.AuthExchangeID, s.MarkerHash, s.VerifiedAt, s.LastUsedAt, s.ExpiresAt,
		string(cleanup), joinRedteamEvidence(evidence), capability).Scan(&id)
	if err != nil {
		return 0, err
	}
	return id, nil
}

// GetRedteamSession reads one session by id.
func (d *DB) GetRedteamSession(ctx context.Context, id int64) (*RedteamSession, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	rows, err := d.QueryContext(ctx, `SELECT `+redteamSessionCols+` FROM redteam_sessions WHERE id=$1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, sql.ErrNoRows
	}
	return scanRedteamSession(rows)
}

// RedteamSessionsByTask lists a task's sessions in the given states, newest
// first. An empty states slice lists every state.
func (d *DB) RedteamSessionsByTask(ctx context.Context, taskID string, states []string, limit int) ([]*RedteamSession, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, errors.New("task id is required")
	}
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	query := `SELECT ` + redteamSessionCols + ` FROM redteam_sessions WHERE task_id=$1`
	args := []any{taskID}
	if len(states) > 0 {
		placeholders := make([]string, 0, len(states))
		for _, state := range states {
			args = append(args, state)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
		}
		query += ` AND state IN (` + strings.Join(placeholders, ",") + `)`
	}
	args = append(args, limit)
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args))
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RedteamSession
	for rows.Next() {
		s, err := scanRedteamSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// CountActiveRedteamSessions counts the task's active sessions.
func (d *DB) CountActiveRedteamSessions(ctx context.Context, taskID string) (int, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM redteam_sessions WHERE task_id=$1 AND state='active'`,
		strings.TrimSpace(taskID)).Scan(&n)
	return n, err
}

// SetRedteamSessionState updates the state and, when given, the cleanup payload.
func (d *DB) SetRedteamSessionState(ctx context.Context, id int64, state string, cleanup json.RawMessage) error {
	if d == nil {
		return errors.New("database unavailable")
	}
	if len(cleanup) > 0 && !json.Valid(cleanup) {
		return errors.New("cleanup payload is not JSON")
	}
	var (
		res sql.Result
		err error
	)
	if len(cleanup) > 0 {
		res, err = d.ExecContext(ctx, `UPDATE redteam_sessions SET state=$2, cleanup=$3::jsonb, updated_at=now() WHERE id=$1`, id, state, string(cleanup))
	} else {
		res, err = d.ExecContext(ctx, `UPDATE redteam_sessions SET state=$2, updated_at=now() WHERE id=$1`, id, state)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// TouchRedteamSession records the last use and the renewed expiry.
func (d *DB) TouchRedteamSession(ctx context.Context, id int64, lastUsed, expiresAt time.Time) error {
	if d == nil {
		return errors.New("database unavailable")
	}
	_, err := d.ExecContext(ctx, `UPDATE redteam_sessions SET last_used_at=$2, expires_at=$3, updated_at=now() WHERE id=$1`,
		id, lastUsed, expiresAt)
	return err
}

// SetRedteamSessionCapability records the capability fact that proves a session.
func (d *DB) SetRedteamSessionCapability(ctx context.Context, id, capabilityNodeID int64) error {
	if d == nil {
		return errors.New("database unavailable")
	}
	res, err := d.ExecContext(ctx, `UPDATE redteam_sessions SET capability_node_id=$2, updated_at=now() WHERE id=$1`,
		id, capabilityNodeID)
	if err != nil {
		return err
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return rerr
	}
	if n == 0 {
		// No row updated: the session is gone, and a silent success would leave the
		// held capability unretirable.
		return sql.ErrNoRows
	}
	return nil
}

// AppendRedteamSessionEvidence adds exchange ids to a session's evidence list.
func (d *DB) AppendRedteamSessionEvidence(ctx context.Context, id int64, ids []string) error {
	if d == nil {
		return errors.New("database unavailable")
	}
	if len(ids) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE redteam_sessions
SET evidence_ids = (SELECT ARRAY(SELECT DISTINCT unnest(evidence_ids ||
      CASE WHEN $2 = '' THEN '{}'::text[] ELSE string_to_array($2, ',') END))), updated_at=now()
WHERE id=$1`, id, joinRedteamEvidence(ids))
	return err
}

// AddRedteamSessionAction appends one audit row.
func (d *DB) AddRedteamSessionAction(ctx context.Context, a RedteamSessionAction) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	if a.ExchangeIDs == nil {
		a.ExchangeIDs = []string{}
	}
	var intent any
	if a.IntentID > 0 {
		intent = a.IntentID
	}
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO redteam_session_actions
(session_id, task_id, intent_id, action, command_sha256, command_len, output_sha256, output_len, status, exchange_ids)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,
       CASE WHEN $10 = '' THEN '{}'::text[] ELSE string_to_array($10, ',') END) RETURNING id`,
		a.SessionID, a.TaskID, intent, a.Action, a.CommandSHA256, a.CommandLen, a.OutputSHA256, a.OutputLen, a.Status,
		joinRedteamEvidence(a.ExchangeIDs)).Scan(&id)
	return id, err
}

// CountRedteamSessionActions counts the session's rows of one action.
func (d *DB) CountRedteamSessionActions(ctx context.Context, sessionID int64, action string) (int, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM redteam_session_actions WHERE session_id=$1 AND action=$2`,
		sessionID, action).Scan(&n)
	return n, err
}

// DB exposes the handle for task-scoped bookkeeping that is not graph data, such
// as red-team session rows. Callers must scope every query by exploration or
// task themselves; this accessor adds no filtering.
func (s *ExplorationStore) DB() *DB {
	if s == nil {
		return nil
	}
	return s.db
}

// RedteamSessions returns this exploration's sessions in the given states,
// newest first. An empty states slice lists every state.
func (s *ExplorationStore) RedteamSessions(ctx context.Context, states []string, limit int) ([]*RedteamSession, error) {
	if s == nil || s.db == nil {
		return nil, errors.New("database unavailable")
	}
	if limit <= 0 || limit > 200 {
		limit = 200
	}
	query := `SELECT ` + redteamSessionCols + ` FROM redteam_sessions WHERE exploration_id=$1`
	args := []any{s.expID}
	if len(states) > 0 {
		placeholders := make([]string, 0, len(states))
		for _, state := range states {
			args = append(args, state)
			placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
		}
		query += ` AND state IN (` + strings.Join(placeholders, ",") + `)`
	}
	args = append(args, limit)
	query += fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args))
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RedteamSession
	for rows.Next() {
		sess, err := scanRedteamSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sess)
	}
	return out, rows.Err()
}

// RedteamTasksWithActiveSessions lists the task attributions that still hold an
// active session. The switch-off path uses it to settle every task.
func (d *DB) RedteamTasksWithActiveSessions(ctx context.Context) ([]string, error) {
	if d == nil {
		return nil, errors.New("database unavailable")
	}
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT task_id FROM redteam_sessions WHERE state='active' ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteRedteamSessionsForTask removes a deleted or archived task's session rows
// (the actions cascade). The settlement has already written the residue note to
// the server log, which is the audit trail that outlives the task.
func (d *DB) DeleteRedteamSessionsForTask(ctx context.Context, taskID string) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return 0, errors.New("task id is required")
	}
	res, err := d.ExecContext(ctx, `DELETE FROM redteam_sessions WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RedteamStaleAllActiveSessions marks every active session stale. Called once at
// startup: a process restart never resumes a foothold, because the shell may be
// gone and the run that opened it no longer exists. A stale session can still be
// closed and cleaned.
func (d *DB) RedteamStaleAllActiveSessions(ctx context.Context) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	res, err := d.ExecContext(ctx, `UPDATE redteam_sessions
SET state='stale', updated_at=now() WHERE state='active'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RedteamStaleTaskSessions marks one task's active sessions stale. A resumed task
// must open a new foothold instead of reusing the state of the previous run.
func (d *DB) RedteamStaleTaskSessions(ctx context.Context, taskID string) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return 0, errors.New("task id is required")
	}
	res, err := d.ExecContext(ctx, `UPDATE redteam_sessions
SET state='stale', updated_at=now() WHERE task_id=$1 AND state='active'`, taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReserveRedteamExec reserves one execution slot atomically and writes the audit
// row that will describe it. The count and the insert share a transaction and a
// per-session advisory lock, so concurrent callers cannot both pass the cap; the
// row starts as "pending" and is completed once the outcome is known. Every
// attempt — including a refused one that got this far — is therefore audited.
func (d *DB) ReserveRedteamExec(ctx context.Context, sessionID int64, taskID string, intentID int64,
	command string, maxExec int) (int64, error) {
	if d == nil {
		return 0, errors.New("database unavailable")
	}
	if maxExec <= 0 {
		maxExec = MaxRedteamExecPerSession
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`,
		fmt.Sprintf("redteam-exec:%d", sessionID)); err != nil {
		return 0, err
	}
	// A reservation left "pending" by a process that died is abandoned after the
	// execution timeout; release it here so it neither blocks the cap forever nor
	// hides that it never completed.
	if _, err := tx.ExecContext(ctx, `UPDATE redteam_session_actions SET status='abandoned'
WHERE session_id=$1 AND action='exec' AND status='pending'
  AND created_at < now() - interval '2 minutes'`, sessionID); err != nil {
		return 0, err
	}
	var used int
	if err := tx.QueryRowContext(ctx,
		`SELECT count(*) FROM redteam_session_actions
WHERE session_id=$1 AND action='exec' AND status <> 'abandoned'`,
		sessionID).Scan(&used); err != nil {
		return 0, err
	}
	if used >= maxExec {
		return 0, ErrRedteamExecLimit
	}
	var intent any
	if intentID > 0 {
		intent = intentID
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO redteam_session_actions
(session_id, task_id, intent_id, action, command_sha256, command_len, status, exchange_ids)
VALUES($1,$2,$3,'exec',$4,$5,'pending',
       CASE WHEN $6 = '' THEN '{}'::text[] ELSE string_to_array($6, ',') END) RETURNING id`,
		sessionID, taskID, intent, redteamDigest(command), len(command), "").Scan(&id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, nil
}

// CompleteRedteamSessionAction records the outcome of a reserved execution.
func (d *DB) CompleteRedteamSessionAction(ctx context.Context, actionID int64, status string,
	exchangeIDs []string, outputHash string, outputLen int) error {
	if d == nil {
		return errors.New("database unavailable")
	}
	res, err := d.ExecContext(ctx, `UPDATE redteam_session_actions
SET status=$2, output_sha256=$3, output_len=$4,
    exchange_ids = CASE WHEN $5 = '' THEN '{}'::text[] ELSE string_to_array($5, ',') END
WHERE id=$1`, actionID, status, outputHash, outputLen, joinRedteamEvidence(exchangeIDs))
	if err != nil {
		return err
	}
	n, rerr := res.RowsAffected()
	if rerr != nil {
		return rerr
	}
	if n == 0 {
		// The reservation is gone (deleted session, or a reaper took it): the caller
		// has to know that this execution is not audited.
		return sql.ErrNoRows
	}
	return nil
}

// redteamDigest is the SHA-256 of a command, for the audit row. The command text
// itself is never stored here.
func redteamDigest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
