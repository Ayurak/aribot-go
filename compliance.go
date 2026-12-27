package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
)

// ComplianceService is compliance: standards, controls, diagram scans and framework reports.
type ComplianceService struct{ c *Client }

// ComplianceDashboardViews are the views ComplianceService.Dashboard accepts.
var ComplianceDashboardViews = []string{"trends", "top-assets", "top-controls", "failed-controls", "cloud-stats"}

// Scan calls POST /v2/compliances/diagram-compliance/{diagramID}/scan/. standards may be nil;
// includeRecommendations nil is not sent.
func (s *ComplianceService) Scan(ctx context.Context, diagramID string, standards []string, includeRecommendations *bool, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if standards != nil {
		body["standards"] = standards
	}
	if includeRecommendations != nil {
		body["include_recommendations"] = *includeRecommendations
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/diagram-compliance/%s/scan/", diagramID), nil, body, opts)
}

// ListScans calls GET /v2/compliances/diagram-compliance/{diagramID}/scans/.
func (s *ComplianceService) ListScans(ctx context.Context, diagramID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/diagram-compliance/%s/scans/", diagramID), nil, nil, opts)
}

// GetReport calls GET /v1/compliance-reporting/diagrams/{diagramID}/frameworks/{frameworkID}/report/.
func (s *ComplianceService) GetReport(ctx context.Context, diagramID, frameworkID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/compliance-reporting/diagrams/%s/frameworks/%s/report/", diagramID, frameworkID), nil, nil, opts)
}

// ListFrameworks calls GET /v1/compliance-reporting/diagrams/{diagramID}/frameworks/: the
// frameworks a diagram can be reported against.
func (s *ComplianceService) ListFrameworks(ctx context.Context, diagramID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/compliance-reporting/diagrams/%s/frameworks/", diagramID), nil, nil, opts)
}

// ListFrameworkRegistry calls GET /v2/compliances/frameworks/: the company's framework
// registry (shipped and custom frameworks).
func (s *ComplianceService) ListFrameworkRegistry(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/frameworks/"), nil, nil, opts)
}

// ListStandards calls GET /v2/compliances/standards/.
func (s *ComplianceService) ListStandards(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/standards/"), nil, nil, opts)
}

// GetStandard calls GET /v2/compliances/standards/{standardID}/.
func (s *ComplianceService) GetStandard(ctx context.Context, standardID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/standards/%s/", standardID), nil, nil, opts)
}

// ListControls calls GET /v2/compliances/standards/{standardID}/controls/. category may be
// empty.
func (s *ComplianceService) ListControls(ctx context.Context, standardID, category string, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("category", category).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/standards/%s/controls/", standardID), q, nil, opts)
}

// CustomStandardRequest is the input of ComplianceService.CreateCustomStandard. Extra holds
// any other fields the server accepts; the named fields win over Extra.
type CustomStandardRequest struct {
	Name        string
	Description string
	Controls    []map[string]any
	Extra       map[string]any
}

// CreateCustomStandard calls POST /v2/compliances/standards/create_custom/.
func (s *ComplianceService) CreateCustomStandard(ctx context.Context, req CustomStandardRequest, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"name": req.Name}
	if req.Description != "" {
		body["description"] = req.Description
	}
	if req.Controls != nil {
		body["controls"] = req.Controls
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/compliances/standards/create_custom/"), nil, merge(body, req.Extra), opts)
}

// Dashboard calls GET /v2/compliances/dashboard/{view}/. view is one of
// ComplianceDashboardViews; empty means "trends".
func (s *ComplianceService) Dashboard(ctx context.Context, view string, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	if view == "" {
		view = "trends"
	}
	known := false
	for _, v := range ComplianceDashboardViews {
		if v == view {
			known = true
			break
		}
	}
	if !known {
		return nil, configErr("view must be one of " + strings.Join(ComplianceDashboardViews, ", "))
	}
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/dashboard/%s/", view), filters.addTo(nil), nil, opts)
}
