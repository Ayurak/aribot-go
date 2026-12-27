package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// RemediationService is AI remediation plans (/aribot-api/v2/compliances/remediation/).
// Account ids of 0 are not sent.
type RemediationService struct{ c *Client }

// RemediationListOptions narrows RemediationService.List. Empty values are not sent; Limit 0
// means 50.
type RemediationListOptions struct {
	Severity  string
	Platform  string
	Status    string
	PolicyID  string
	AccountID int64
	Limit     int
	Offset    int
}

// List calls GET /v2/compliances/remediation/.
func (s *RemediationService) List(ctx context.Context, o RemediationListOptions, opts ...CallOption) (json.RawMessage, error) {
	limit := o.Limit
	if limit <= 0 {
		limit = 50
	}
	q := newParams().str("severity", o.Severity).str("platform", o.Platform).str("status", o.Status).
		str("policy_id", o.PolicyID).num("account_id", o.AccountID).num("limit", int64(limit)).
		num("offset", int64(o.Offset)).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/remediation/"), q, nil, opts)
}

// Get calls GET /v2/compliances/remediation/{remediationID}/.
func (s *RemediationService) Get(ctx context.Context, remediationID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/%s/", remediationID), nil, nil, opts)
}

// GenerateForPolicy calls POST /v2/compliances/remediation/generate_for_policy/. resourceID
// may be empty; planContext is sent as "context" and may be nil.
func (s *RemediationService) GenerateForPolicy(ctx context.Context, policyID string, accountID int64, resourceID string, planContext map[string]any, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"policy_id": policyID, "account_id": accountID}
	if resourceID != "" {
		body["resource_id"] = resourceID
	}
	if planContext != nil {
		body["context"] = planContext
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/remediation/generate_for_policy/"), nil, body, opts)
}

// ScanResultsRemediationRequest is the input of RemediationService.GenerateForScanResults.
// Empty values are not sent.
type ScanResultsRemediationRequest struct {
	AccountID      int64
	ScanID         int64
	PolicyIDs      []string
	SeverityFilter []string
	MaxPlans       int
}

// GenerateForScanResults calls POST /v2/compliances/remediation/generate_for_scan_results/.
func (s *RemediationService) GenerateForScanResults(ctx context.Context, req ScanResultsRemediationRequest, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"account_id": req.AccountID, "scan_id": req.ScanID}
	if req.PolicyIDs != nil {
		body["policy_ids"] = req.PolicyIDs
	}
	if req.SeverityFilter != nil {
		body["severity_filter"] = req.SeverityFilter
	}
	if req.MaxPlans > 0 {
		body["max_plans"] = req.MaxPlans
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/remediation/generate_for_scan_results/"), nil, body, opts)
}

// GenerateForViolations calls POST /v2/compliances/remediation/generate_for_violations/.
// severity and category may be empty; limit 0 means 50.
func (s *RemediationService) GenerateForViolations(ctx context.Context, accountID int64, severity, category string, limit int, opts ...CallOption) (map[string]any, error) {
	if limit <= 0 {
		limit = 50
	}
	body := map[string]any{"account_id": accountID, "limit": limit}
	if severity != "" {
		body["severity"] = severity
	}
	if category != "" {
		body["category"] = category
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/remediation/generate_for_violations/"), nil, body, opts)
}

// MarkStatus calls POST /v2/compliances/remediation/{remediationID}/mark_status/. notes may be
// empty.
func (s *RemediationService) MarkStatus(ctx context.Context, remediationID, status, notes string, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"status": status}
	if notes != "" {
		body["notes"] = notes
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/remediation/%s/mark_status/", remediationID), nil, body, opts)
}

// Regenerate calls POST /v2/compliances/remediation/{remediationID}/regenerate/.
// planContext is sent as "context" and may be nil.
func (s *RemediationService) Regenerate(ctx context.Context, remediationID string, planContext map[string]any, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if planContext != nil {
		body["context"] = planContext
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/remediation/%s/regenerate/", remediationID), nil, body, opts)
}

func accountQuery(accountID int64) url.Values {
	return newParams().num("account_id", accountID).values()
}

// Stats calls GET /v2/compliances/remediation/stats/.
func (s *RemediationService) Stats(ctx context.Context, accountID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/stats/"), accountQuery(accountID), nil, opts)
}

// BySeverity calls GET /v2/compliances/remediation/by_severity/.
func (s *RemediationService) BySeverity(ctx context.Context, accountID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/by_severity/"), accountQuery(accountID), nil, opts)
}

// ByPolicy calls GET /v2/compliances/remediation/by_policy/.
func (s *RemediationService) ByPolicy(ctx context.Context, accountID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/by_policy/"), accountQuery(accountID), nil, opts)
}

// ViolationsSummary calls GET /v2/compliances/remediation/violations_summary/.
func (s *RemediationService) ViolationsSummary(ctx context.Context, accountID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/violations_summary/"), accountQuery(accountID), nil, opts)
}

// ForStandard calls GET /v2/compliances/remediation/for_standard/.
func (s *RemediationService) ForStandard(ctx context.Context, standardID string, accountID int64, opts ...CallOption) (map[string]any, error) {
	q := newParams().str("standard_id", standardID).num("account_id", accountID).values()
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/remediation/for_standard/"), q, nil, opts)
}
