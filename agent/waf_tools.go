package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/artex/wire"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// wafEvidenceReader returns the traffic reader the red-team tools need.
func wafEvidenceReader(ctx context.Context, rec WireRecorder) (accessExchangeReader, int64, error) {
	reader, err := redteamAccessReader(rec)
	if err != nil {
		return nil, 0, err
	}
	taskID, err := strconv.ParseInt(strings.TrimSpace(wireTaskID(ctx)), 10, 64)
	if err != nil || taskID <= 0 {
		return nil, 0, errors.New("this tool needs a task run with a numeric task id")
	}
	return reader, taskID, nil
}

// redteamExchange reads one recorded exchange of this task.
func redteamExchange(ctx context.Context, reader accessExchangeReader, taskID int64, id string) (traffic.AccessExchange, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return traffic.AccessExchange{}, errors.New("an exchange_id is required")
	}
	x, err := reader.AccessExchange(ctx, taskID, id)
	if err != nil {
		return traffic.AccessExchange{}, errors.New("exchange_id cannot be read: it has to be the id of a complete exchange of this task")
	}
	if strings.TrimSpace(x.URL) == "" {
		return traffic.AccessExchange{}, errors.New("the exchange has no URL")
	}
	return x, nil
}

// wafObservedOf trims a recorded exchange into the shape classification reads.
func wafObservedOf(x traffic.AccessExchange) wire.WAFObservedResponse {
	return wire.WAFObservedResponse{
		Status:  x.Answer.Status,
		Headers: wafHeadersOf(x.Answer.Headers),
		Body:    x.Answer.Body,
	}
}

func wafHeadersOf(in []traffic.HARHeader) []wire.Header {
	out := make([]wire.Header, 0, len(in))
	for _, h := range in {
		out = append(out, wire.Header{Name: h.Name, Value: h.Value})
	}
	return out
}

// wafProfileFromExchanges classifies one host+route and fills the evidence ids.
func wafProfileFromExchanges(benign, blocked traffic.AccessExchange) wire.WAFProfile {
	u, _ := url.Parse(blocked.URL)
	var port int
	scheme, host := "", ""
	if u != nil {
		scheme, host = u.Scheme, u.Hostname()
		port = wire.WAFPortOf(u.Scheme, u.Port())
	}
	ids := []string{}
	if benign.ID != "" && benign.ID != blocked.ID {
		ids = append(ids, benign.ID)
	}
	if blocked.ID != "" {
		ids = append(ids, blocked.ID)
	}
	return wire.ClassifyWAFProfile(host, scheme, port,
		wire.WAFRouteKey(blocked.Method, blocked.URL),
		wafObservedOf(benign), wafObservedOf(blocked), ids, time.Now())
}

// --- waf_profile ---

type wafProfileInput struct {
	Action            string `json:"action"`
	BlockedExchangeID string `json:"blocked_exchange_id"`
	BenignExchangeID  string `json:"benign_exchange_id"`
	Host              string `json:"host"`
	RouteKey          string `json:"route_key"`
}

type wafProfileOutput struct {
	ProfileID       int64            `json:"profile_id,omitempty"`
	Host            string           `json:"host"`
	RouteKey        string           `json:"route_key"`
	BlockKind       string           `json:"block_kind"`
	BlockStatus     int              `json:"block_status,omitempty"`
	VendorHints     []string         `json:"vendor_hints,omitempty"`
	Confidence      string           `json:"confidence"`
	Fragment        string           `json:"fragment,omitempty"`
	EvidenceIDs     []string         `json:"evidence_ids"`
	SuggestedFamily []string         `json:"suggested_variants,omitempty"`
	Backoff         bool             `json:"backoff,omitempty"`
	WorthBypassing  bool             `json:"worth_bypassing"`
	Note            string           `json:"note"`
	Profiles        []map[string]any `json:"profiles,omitempty"`
}

func (t *ToolSet) wafProfileTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolWAFProfile,
		Description: "Turn a refused request into a structured WAF profile fact (host, route, block kind, vendor hints) read from the recorded exchange, " +
			"and say whether a bypass is worth trying. Give blocked_exchange_id (a recorded 403/406/200-block/429 exchange of this task) and optionally " +
			"benign_exchange_id (a normal exchange of the same host and route). It records a waf_profile fact with evidence ids and never stores the full body, " +
			"a Cookie or an Authorization header. block_kind=none is reported as no_waf_detected, never as \"a WAF exists\"; block_kind=rate_limited asks you to back off. " +
			"Use action=list or get to read profiles written earlier.",
		Schema: obj(map[string]any{
			"action":              str("classify (default) | get | list"),
			"blocked_exchange_id": str("required for classify: the recorded exchange that was refused"),
			"benign_exchange_id":  str("optional for classify: a normal exchange of the same host and route"),
			"host":                str("for get/list: filter by host"),
			"route_key":           str("for get/list: filter by route key such as GET /search"),
		}),
		ReadOnly: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var in wafProfileInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolWAFProfile + " input: " + err.Error()), nil
			}
			out, err := runWAFProfile(ctx, t, in)
			if err != nil {
				return actool.Errorf(toolWAFProfile + ": " + err.Error()), nil
			}
			b, err := json.Marshal(out)
			if err != nil {
				return actool.Errorf(toolWAFProfile + ": the result could not be encoded"), nil
			}
			return actool.Text(string(b)), nil
		},
	})
}

func runWAFProfile(ctx context.Context, t *ToolSet, in wafProfileInput) (*wafProfileOutput, error) {
	rec, err := redteamGate(ctx, toolWAFProfile)
	if err != nil {
		return nil, err
	}
	if t.ts == nil {
		return nil, errors.New("the exploration graph is not available, so no profile could be recorded")
	}
	reader, taskID, err := wafEvidenceReader(ctx, rec)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "", "classify":
	case "list", "get":
		return wafProfilesList(t, in)
	default:
		return nil, fmt.Errorf("unknown action %q: use classify, get or list", in.Action)
	}
	blocked, err := redteamExchange(ctx, reader, taskID, in.BlockedExchangeID)
	if err != nil {
		return nil, err
	}
	benign := blocked
	if strings.TrimSpace(in.BenignExchangeID) != "" {
		if benign, err = redteamExchange(ctx, reader, taskID, in.BenignExchangeID); err != nil {
			return nil, err
		}
		if benign.ID != "" && traffic.AccessOrigin(benign.URL) != traffic.AccessOrigin(blocked.URL) {
			return nil, errors.New("benign_exchange_id is on another origin than blocked_exchange_id")
		}
	}
	profile := wafProfileFromExchanges(benign, blocked)
	out := &wafProfileOutput{
		Host: profile.Host, RouteKey: profile.RouteKey, BlockKind: string(profile.BlockKind),
		BlockStatus: profile.BlockStatus, VendorHints: profile.VendorHints, Confidence: profile.Confidence,
		Fragment: profile.Fragment, EvidenceIDs: profile.EvidenceIDs, Backoff: profile.Backoff(),
		WorthBypassing: profile.Blocked(),
	}
	if profile.Blocked() {
		out.SuggestedFamily = wire.RecommendedWAFVariants(profile, string(wire.WAFBodyKindFor(wafRequestOf(blocked))))
	}
	switch {
	case profile.BlockKind == wire.WAFBlockNone:
		out.Note = "no_waf_detected: the two answers do not differ in a way that shows a refus."
	case profile.Backoff():
		out.Note = "rate_limited: back off and retry later; a payload sweep now would only deepen the limit."
	case out.WorthBypassing:
		out.Note = "a refusal was observed; run waf_bypass. A candidate still has to pass a semantic oracle."
	}
	payload := map[string]any{
		"subtype":            db.FactSubtypeWAFProfile,
		"host":               profile.Host,
		"scheme":             profile.Scheme,
		"port":               profile.Port,
		"route_key":          profile.RouteKey,
		"block_kind":         string(profile.BlockKind),
		"block_status":       profile.BlockStatus,
		"block_signature":    profile.BlockSignature,
		"baseline_signature": profile.BaselineSignature,
		"confidence":         profile.Confidence,
		"observed_at":        redteamNowRFC3339(profile.ObservedAt),
		"expires_at":         redteamNowRFC3339(profile.ExpiresAt),
		"evidence_ids":       profile.EvidenceIDs,
		"seed_exchange_id":   blocked.ID,
		// The fragment and the vendor hints are the target's own words. The source
		// marks the fact as untrusted content for every reader, so a hostile block
		// page can never look like a platform instruction.
		"source": factSourceTargetResponse,
	}
	if benign.ID != "" && benign.ID != blocked.ID {
		payload["benign_exchange_id"] = benign.ID
	}
	if len(profile.VendorHints) > 0 {
		payload["vendor_hints"] = profile.VendorHints
	}
	if profile.Fragment != "" {
		payload["fragment"] = profile.Fragment
	}
	if len(out.SuggestedFamily) > 0 {
		payload["suggested_variants"] = out.SuggestedFamily
	}
	summary := fmt.Sprintf("WAF profile %s %s: block_kind=%s status=%d", profile.Host, profile.RouteKey, profile.BlockKind, profile.BlockStatus)
	if profile.BlockKind == wire.WAFBlockNone {
		summary = fmt.Sprintf("WAF profile %s %s: no block observed", profile.Host, profile.RouteKey)
	}
	payload["summary"] = summary
	id, err := t.ts.AddNode(db.KindFact, payload, 0, "confirmed", t.worker, nil)
	if err != nil {
		return nil, fmt.Errorf("the profile could not be recorded: %w", err)
	}
	out.ProfileID = id
	return out, nil
}

func wafRequestOf(x traffic.AccessExchange) wire.RawHTTPRequest {
	headers := make([]wire.Header, 0, len(x.Headers))
	for _, h := range x.Headers {
		headers = append(headers, wire.Header{Name: h.Name, Value: h.Value})
	}
	return wire.RawHTTPRequest{Method: x.Method, URL: x.URL, Headers: headers, Body: x.Body}
}

// wafProfilesList renders the recorded profiles for get/list.
func wafProfilesList(t *ToolSet, in wafProfileInput) (*wafProfileOutput, error) {
	nodes, err := t.ts.FactsBySubtype(db.FactSubtypeWAFProfile)
	if err != nil {
		return nil, err
	}
	hostFilter := strings.ToLower(strings.TrimSpace(in.Host))
	routeFilter := strings.TrimSpace(in.RouteKey)
	out := &wafProfileOutput{Profiles: []map[string]any{}}
	for _, n := range nodes {
		if isInactiveChainNode(n) {
			continue
		}
		var p map[string]any
		if err := json.Unmarshal(n.Payload, &p); err != nil {
			continue
		}
		host, _ := p["host"].(string)
		route, _ := p["route_key"].(string)
		if hostFilter != "" && strings.ToLower(host) != hostFilter {
			continue
		}
		if routeFilter != "" && route != routeFilter {
			continue
		}
		entry := map[string]any{"id": n.ID}
		for _, key := range []string{"host", "route_key", "block_kind", "block_status", "vendor_hints", "confidence", "observed_at", "expires_at", "evidence_ids", "supersedes"} {
			if v, ok := p[key]; ok {
				entry[key] = v
			}
		}
		// A profile past its TTL is shown but marked: the bypass run refuses it and
		// the planner must re-classify instead of reusing a stale reading.
		if expires, ok := p["expires_at"].(string); ok && strings.TrimSpace(expires) != "" {
			if at, perr := time.Parse(time.RFC3339, expires); perr == nil && time.Now().After(at) {
				entry["expired"] = true
			}
		}
		out.Profiles = append(out.Profiles, entry)
		if len(out.Profiles) >= 20 {
			break
		}
	}
	if len(out.Profiles) == 0 {
		out.Note = "no waf_profile fact was recorded for this filter"
	}
	return out, nil
}

// wafProfileListTool is the planner's read-only view of the profiles.
func (t *ToolSet) wafProfileListTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: toolWAFProfileList,
		Description: "Read the WAF profiles recorded for this task: host, route key, block kind, vendor hints, confidence and expiry. " +
			"Read-only: it sends no request and cannot create a profile.",
		Schema: obj(map[string]any{
			"host":      str("optional host filter"),
			"route_key": str("optional route key filter, such as GET /search"),
		}),
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if !RedteamEnabledFrom(ctx) {
				return actool.Errorf(toolWAFProfileList + " refused: the red-team exploitation switch is off"), nil
			}
			if t.ts == nil {
				return actool.Errorf(toolWAFProfileList + ": the exploration graph is not available"), nil
			}
			var in wafProfileInput
			if err := json.Unmarshal(input, &in); err != nil {
				return actool.Errorf("invalid " + toolWAFProfileList + " input"), nil
			}
			out, err := wafProfilesList(t, in)
			if err != nil {
				return actool.Errorf(toolWAFProfileList + ": " + err.Error()), nil
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	})
}
