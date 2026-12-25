package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
)

// redteamTimeoutMS is the per-request timeout of a red-team tool request.
const redteamTimeoutMS = 15_000

// Delivery failure kinds. A caller must never mark a session unhealthy for a
// failure that sent nothing: only transport, recording and budget failures say
// something about the session itself.
const (
	redteamFailurePolicy      = "policy"       // the target gate or the egress policy refused it
	redteamFailureLease       = "lease"        // the host mutation lease is held elsewhere
	redteamFailureNotSent     = "not_sent"     // the sender stopped before sending
	redteamFailureNotRecorded = "not_recorded" // evidence could not be written
	redteamFailureTransport   = "transport"    // the connection failed
	redteamFailureIncomplete  = "incomplete"   // the answer was cut short
	redteamFailureRateLimited = "rate_limited" // a rate limit or bot check answered
	redteamFailureBudget      = "budget"       // the request budget is exhausted
)

// redteamError carries the failure kind beside the message.
type redteamError struct {
	Kind string
	Err  error
}

func (e *redteamError) Error() string { return e.Err.Error() }

func (e *redteamError) Unwrap() error { return e.Err }

// redteamFailureKind returns the kind of a red-team failure, "" when it is not
// one.
func redteamFailureKind(err error) string {
	var re *redteamError
	if errors.As(err, &re) {
		return re.Kind
	}
	return ""
}

// redteamSessionUnhealthy reports whether this failure means the session can no
// longer be used. A policy or lease refusal sent nothing, so the session is
// still healthy.
func redteamSessionUnhealthy(kind string) bool {
	switch kind {
	case redteamFailureTransport, redteamFailureNotRecorded, redteamFailureIncomplete:
		return true
	}
	return false
}

func newRedteamFailure(kind string, err error) error {
	if err == nil {
		err = errors.New(kind)
	}
	return &redteamError{Kind: kind, Err: err}
}

// redteamSender sends requests derived from one recorded exchange: it reuses
// that exchange's carried headers and credentials, sends under the task egress
// policy and mutation lease, and records every response through the red-team
// task recorder. Credentials never leave Go.
type redteamSender struct {
	ctx    context.Context
	tool   string
	base   traffic.AccessExchange
	sender *authMatrixSender
	// budget caps the requests this sender may put on the wire. 0 = unlimited.
	// The cap is enforced here, before each send, so no oracle can overrun it.
	budget int
}

// newRedteamSender binds a sender to a recorded exchange of this task.
func newRedteamSender(ctx context.Context, tool string, base traffic.AccessExchange) *redteamSender {
	return &redteamSender{
		ctx:    ctx,
		tool:   tool,
		base:   base,
		sender: &authMatrixSender{ctx: ctx, tool: tool},
	}
}

// limit sets the request budget.
func (s *redteamSender) limit(n int) { s.budget = n }

// exhausted reports whether the budget is used up.
func (s *redteamSender) exhausted() bool {
	return s.budget > 0 && s.sender.sent >= s.budget
}

// origin is the scheme://host:port the seed exchange belongs to.
func (s *redteamSender) origin() string { return traffic.AccessOrigin(s.base.URL) }

// withValue rewrites the seed request so one parameter carries value.
func (s *redteamSender) withValue(in, param, value string) (wire.RawHTTPRequest, error) {
	x, err := traffic.WithProbeValue(s.base, in, param, value)
	if err != nil {
		return wire.RawHTTPRequest{}, err
	}
	return s.request(x)
}

// request renders one request from a full exchange, keeping its carried headers
// and credentials.
func (s *redteamSender) request(x traffic.AccessExchange) (wire.RawHTTPRequest, error) {
	credentials, carried := traffic.SplitAccessHeaders(x.Headers)
	row := authMatrixRow{source: x, carried: append(carried, credentials...)}
	req := row.request(authMatrixIdentity{})
	req.TimeoutMS = redteamTimeoutMS
	if strings.TrimSpace(req.URL) == "" {
		return wire.RawHTTPRequest{}, errors.New("the request has no URL")
	}
	return req, nil
}

// deliver validates the request against the target gate and the egress policy,
// then sends it under the task mutation lease and records it. mutation marks a
// request that changes target state, which takes the host lease.
func (s *redteamSender) deliver(req wire.RawHTTPRequest, mutation bool) (traffic.AccessAnswer, authMatrixAnswer, error) {
	if s.exhausted() {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: redteamFailureBudget},
			newRedteamFailure(redteamFailureBudget, fmt.Errorf("%s: the request budget of %d is exhausted", s.tool, s.budget))
	}
	if err := validateWireRequests(s.ctx, s.tool, []wire.RawHTTPRequest{req}); err != nil {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: redteamFailurePolicy},
			newRedteamFailure(redteamFailurePolicy, err)
	}
	if err := intercept.CheckStatefulTool(s.ctx, s.tool, nil, req.URL, req.Method); err != nil {
		return traffic.AccessAnswer{}, authMatrixAnswer{Error: redteamFailureLease},
			newRedteamFailure(redteamFailureLease, err)
	}
	answer, shown := s.sender.deliver(req, mutation)
	if shown.Error != "" {
		kind := redteamFailureTransport
		switch shown.Error {
		case "blocked_by_policy":
			kind = redteamFailurePolicy
		case "not_sent":
			kind = redteamFailureNotSent
		case "not_recorded":
			kind = redteamFailureNotRecorded
		case "login_held":
			kind = redteamFailureLease
		case "rate_limit_or_bot_check":
			kind = redteamFailureRateLimited
		}
		return answer, shown, newRedteamFailure(kind, fmt.Errorf("%s: the request was not completed (%s)", s.tool, shown.Error))
	}
	if !answer.Whole {
		return answer, shown, newRedteamFailure(redteamFailureIncomplete, fmt.Errorf("%s: the response was cut short", s.tool))
	}
	return answer, shown, nil
}

// sent is how many requests this sender put on the wire.
func (s *redteamSender) sent() int { return s.sender.sent }

// stopped is the reason the sender stopped early, empty when it did not.
func (s *redteamSender) stopped() string { return s.sender.stopped }

// --- command marker oracle ---

// redteamMarkerNonceBytes is the entropy of one marker nonce (32 hex chars).
const redteamMarkerNonceBytes = 16

// redteamMarkerPrefix labels the token that only a real command execution can
// print.
const redteamMarkerPrefix = "ARTEX-"

// markerNonce returns a fresh random hex nonce.
func markerNonce() (string, error) {
	b := make([]byte, redteamMarkerNonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// MarkerShellCommand renders the POSIX command that proves execution.
//
// The command prints ARTEX-<reverse(outNonce)>. The response carrying that token
// cannot be produced by echoing the request: the reversed form is computed on
// the target. inNonce is placed after a shell comment so it travels in the
// request (a reflection probe) without being executed.
func MarkerShellCommand(outNonce, inNonce string) string {
	return "printf '" + redteamMarkerPrefix + "%s\\n' \"$(printf '%s' '" + outNonce + "' | rev)\" # " + inNonce
}

// MarkerExpectedToken is the token a successful execution must return.
func MarkerExpectedToken(outNonce string) string {
	runes := []rune(outNonce)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return redteamMarkerPrefix + string(runes)
}

// MarkerVerdict values. Only confirmed proves that a command ran.
const (
	MarkerConfirmed     = "confirmed"
	MarkerReflectedOnly = "reflected_only"
	MarkerNoOutput      = "no_output"
	MarkerInconclusive  = "inconclusive"
	MarkerNotSent       = "not_sent"

	markerRoundsRequired = 2
)

// markerStep is one recorded marker round, as evidence.
type markerStep struct {
	Round      int    `json:"round"`
	Status     int    `json:"status,omitempty"`
	ExchangeID string `json:"exchange_id,omitempty"`
	Matched    bool   `json:"matched"`
	Reflected  bool   `json:"reflected_only,omitempty"`
	Error      string `json:"error,omitempty"`
}

// markerVerdict is the oracle's answer, with the exchange ids that prove it.
type markerVerdict struct {
	Verdict     string       `json:"verdict"`
	Reason      string       `json:"reason"`
	Confirmed   bool         `json:"confirmed"`
	Rounds      int          `json:"rounds"`
	Steps       []markerStep `json:"steps"`
	ExchangeIDs []string     `json:"exchange_ids"`
	// OutNonces are the nonces the target actually computed over. They bind the
	// session's marker_hash to this verification instead of a constant.
	OutNonces []string `json:"-"`
}

// markerSendFn sends the value rendered for one round and returns the answer,
// its exchange id and any transport error.
type markerSendFn func(round int, rendered string) (traffic.AccessAnswer, string, error)

// runCommandMarker runs the marker oracle over render/send. It requires two
// rounds with different nonces that both return the computed token; a response
// that only repeats an input nonce is reported as reflected_only, never as
// execution.
func runCommandMarker(render func(outNonce, inNonce string) (value string, err error), send markerSendFn) markerVerdict {
	out := markerVerdict{Verdict: MarkerInconclusive, Steps: []markerStep{}, ExchangeIDs: []string{}, OutNonces: []string{}}
	matched := 0
	reflected := 0
	for round := 1; round <= markerRoundsRequired; round++ {
		outNonce, err := markerNonce()
		if err != nil {
			out.Reason = "a nonce could not be generated"
			return out
		}
		inNonce, err := markerNonce()
		if err != nil {
			out.Reason = "a nonce could not be generated"
			return out
		}
		value, err := render(outNonce, inNonce)
		if err != nil {
			out.Reason = "the marker value could not be rendered: " + err.Error()
			out.Verdict = MarkerNotSent
			return out
		}
		out.OutNonces = append(out.OutNonces, outNonce)
		answer, exchangeID, err := send(round, value)
		step := markerStep{Round: round, Status: answer.Status, ExchangeID: exchangeID}
		out.Rounds = round
		if exchangeID != "" {
			out.ExchangeIDs = append(out.ExchangeIDs, exchangeID)
		}
		if err != nil {
			step.Error = err.Error()
			out.Steps = append(out.Steps, step)
			out.Verdict = MarkerNotSent
			out.Reason = "a marker request was not completed: " + err.Error()
			return out
		}
		body := string(answer.Body)
		expected := MarkerExpectedToken(outNonce)
		step.Matched = strings.Contains(body, expected)
		// The request carried inNonce after a shell comment. Seeing it back means
		// the input was echoed; seeing outNonce in clear (not reversed) means the
		// payload never ran.
		step.Reflected = !step.Matched && (strings.Contains(body, inNonce) || strings.Contains(body, outNonce))
		if step.Matched {
			matched++
		}
		if step.Reflected {
			reflected++
		}
		out.Steps = append(out.Steps, step)
	}
	switch {
	case matched == markerRoundsRequired:
		out.Verdict, out.Confirmed = MarkerConfirmed, true
		out.Reason = fmt.Sprintf("%d rounds with different nonces returned the computed token, so the command really ran", matched)
	case reflected == markerRoundsRequired:
		out.Verdict = MarkerReflectedOnly
		out.Reason = "the answers only repeat what the request contained; nothing was executed"
	case matched == 0:
		out.Verdict = MarkerNoOutput
		out.Reason = "no answer contained the computed token; nothing proves that the command ran"
	default:
		out.Verdict = MarkerInconclusive
		out.Reason = "only some of the rounds returned the computed token"
	}
	return out
}

// markerHash binds a session to the nonces the target actually computed over, so
// the stored value is unique to this verification.
func markerHash(kind, url string, nonces []string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s", kind, url, strings.Join(nonces, "|"))
	return hex.EncodeToString(h.Sum(nil))
}

// redteamHashHex is used for the command/output digests stored in the audit
// table; it never stores the text itself.
func redteamHashHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// parseRedteamSessionID parses a session id supplied by the model.
func parseRedteamSessionID(raw string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("session_id has to be a positive integer returned by getshell_open or getshell_list")
	}
	return id, nil
}

// redteamSameOrigin reports whether two URLs share scheme, host and port. A
// request may reuse a session's credentials only on its own origin.
func redteamSameOrigin(a, b string) bool {
	oa, ob := traffic.AccessOrigin(a), traffic.AccessOrigin(b)
	return oa != "" && oa == ob
}
