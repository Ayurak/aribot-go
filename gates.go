package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
)

// GatesService is the security gates API (/aribot-api/v2/gates/): the server's pass, warn
// or block decision for a code change, made from the company's signed rules. Only file paths
// and changed line ranges are sent; file contents never are.
type GatesService struct{ c *Client }

// ChangedFile is one file of a change: its repository-relative path and the new-side line
// ranges that changed, inclusive, as [start, end] pairs.
type ChangedFile struct {
	Path         string   `json:"path"`
	ChangedLines [][2]int `json:"changed_lines"`
}

// GateDecideRequest is the input of GatesService.Decide.
type GateDecideRequest struct {
	// GateConfigID is the gate configuration's id (see ListGateConfigs).
	GateConfigID int64
	// Gate is "build", "pull_request" or "ide".
	Gate string
	// HeadSHA is the commit sha (hex). It may be empty for the "ide" gate.
	HeadSHA string
	// Files are the changed paths and line ranges.
	Files []ChangedFile
	// Dirty is true when the change includes edits not committed to HeadSHA.
	Dirty bool
}

// GateDecision is the server's decision for a change.
//
// Outcome is "allow", "warn" or "block". Findings are kept as decoded JSON objects; Raw holds
// the whole response, including fields this struct does not name.
type GateDecision struct {
	Outcome       string           `json:"outcome"`
	RuleSetSHA    *string          `json:"rule_set_sha"`
	Reasons       []string         `json:"reasons"`
	UnmappedFiles []string         `json:"unmapped_files"`
	Findings      []map[string]any `json:"findings"`
	GateRunID     *int64           `json:"gate_run_id"`
	Gate          string           `json:"gate"`
	HeadSHA       string           `json:"head_sha"`

	Raw json.RawMessage `json:"-"`
}

// Passed reports whether the change may proceed: true only for "allow" and "warn".
// Any other outcome, including one this SDK does not know, counts as blocked.
func (d *GateDecision) Passed() bool {
	return d != nil && (d.Outcome == "allow" || d.Outcome == "warn")
}

// Decide calls POST /v2/gates/decide/: the gate decision for a change.
func (s *GatesService) Decide(ctx context.Context, req GateDecideRequest, opts ...CallOption) (*GateDecision, error) {
	if req.Gate == "" {
		return nil, configErr("the gate is required (build, pull_request or ide)")
	}
	files := make([]ChangedFile, 0, len(req.Files))
	for _, f := range req.Files {
		lines := f.ChangedLines
		if lines == nil {
			lines = [][2]int{}
		}
		files = append(files, ChangedFile{Path: f.Path, ChangedLines: lines})
	}
	body := map[string]any{
		"gate_config_id": req.GateConfigID,
		"gate":           req.Gate,
		"files":          files,
		"dirty":          req.Dirty,
	}
	if req.HeadSHA != "" {
		body["head_sha"] = req.HeadSHA
	}
	p := route("/v2/gates/decide/")
	data, err := s.c.call(ctx, http.MethodPost, p, nil, body, opts)
	if err != nil {
		return nil, err
	}
	var d GateDecision
	if err := decodeInto(http.MethodPost, p.path, data, &d); err != nil {
		return nil, err
	}
	d.Raw = json.RawMessage(data)
	return &d, nil
}

// FeedbackFile calls POST /v2/gates/feedback/file/: the component, requirements, threats and
// findings for one file. changedLines may be nil.
func (s *GatesService) FeedbackFile(ctx context.Context, gateConfigID int64, path string, changedLines [][2]int, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"gate_config_id": gateConfigID, "path": path}
	if len(changedLines) > 0 {
		body["changed_lines"] = changedLines
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/gates/feedback/file/"), nil, body, opts)
}

// Fix calls GET /v2/gates/fix/{findingRef}/: fix steps and the suggested patch for one
// finding (the fix_ref of a decision's finding).
func (s *GatesService) Fix(ctx context.Context, findingRef string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/gates/fix/%s/", findingRef), nil, nil, opts)
}

// GateRunsFilter narrows GatesService.GateRuns. Zero values are not sent.
type GateRunsFilter struct {
	HeadSHA      string
	PullRequest  int64
	GateConfigID int64
}

// GateRuns calls GET /v2/gates/gate-runs/: recent gate runs for a head sha, pull request or
// gate configuration.
func (s *GatesService) GateRuns(ctx context.Context, f GateRunsFilter, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("head_sha", f.HeadSHA).num("pr", f.PullRequest).num("gate_config", f.GateConfigID).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/gates/gate-runs/"), q, nil, opts)
}

// ListGateConfigs calls GET /v2/gates/gate-configs/.
func (s *GatesService) ListGateConfigs(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/gates/gate-configs/"), nil, nil, opts)
}

// ListRules calls GET /v2/gates/rules/. kind may be empty; library nil means both library and
// company rules.
func (s *GatesService) ListRules(ctx context.Context, kind string, library *bool, opts ...CallOption) (json.RawMessage, error) {
	p := newParams().str("kind", kind)
	if library != nil {
		p = p.str("library", strconv.FormatBool(*library))
	}
	return s.c.raw(ctx, http.MethodGet, route("/v2/gates/rules/"), p.values(), nil, opts)
}

// ActiveRuleSet calls GET /v2/gates/rule-sets/active/: the signed rule set the gates enforce
// now.
func (s *GatesService) ActiveRuleSet(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/gates/rule-sets/active/"), nil, nil, opts)
}
