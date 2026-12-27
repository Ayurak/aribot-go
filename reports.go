package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// ReportsService is threat model reports (/aribot-api/v2/threat-modeling/reports/).
type ReportsService struct{ c *Client }

// List calls GET /v2/threat-modeling/reports/.
func (s *ReportsService) List(ctx context.Context, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/reports/"), filters.addTo(nil), nil, opts)
}

// Create calls POST /v2/threat-modeling/reports/. reportType defaults to "comprehensive";
// options are extra body fields and may be nil.
func (s *ReportsService) Create(ctx context.Context, diagramID, reportType string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	if reportType == "" {
		reportType = "comprehensive"
	}
	body := merge(map[string]any{"diagram_id": diagramID, "report_type": reportType}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/reports/"), nil, body, opts)
}

// Get calls GET /v2/threat-modeling/reports/{reportID}/.
func (s *ReportsService) Get(ctx context.Context, reportID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/reports/%s/", itoa(reportID)), nil, nil, opts)
}

// Export calls POST /v2/threat-modeling/reports/{reportID}/export/ (the route accepts POST
// only) and returns the response body as it is. format defaults to "pdf"; options are extra
// body fields and may be nil.
func (s *ReportsService) Export(ctx context.Context, reportID int64, format string, options map[string]any, opts ...CallOption) ([]byte, error) {
	if format == "" {
		format = "pdf"
	}
	body := merge(map[string]any{"format": format}, options)
	return s.c.call(ctx, http.MethodPost, route("/v2/threat-modeling/reports/%s/export/", itoa(reportID)), nil, body, opts)
}

// Share calls POST /v2/threat-modeling/reports/{reportID}/share/. options may be nil.
func (s *ReportsService) Share(ctx context.Context, reportID int64, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/reports/%s/share/", itoa(reportID)), nil, orEmpty(options), opts)
}

// GetShared calls GET /v2/threat-modeling/reports/shared/{shareToken}/.
func (s *ReportsService) GetShared(ctx context.Context, shareToken string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/reports/shared/%s/", shareToken), nil, nil, opts)
}

// Email calls POST /v2/threat-modeling/reports/{reportID}/email/. options may be nil.
func (s *ReportsService) Email(ctx context.Context, reportID int64, recipients []string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	if recipients == nil {
		recipients = []string{}
	}
	body := merge(map[string]any{"recipients": recipients}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/reports/%s/email/", itoa(reportID)), nil, body, opts)
}

// Status calls GET /v2/threat-modeling/reports/{reportID}/status/.
func (s *ReportsService) Status(ctx context.Context, reportID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/reports/%s/status/", itoa(reportID)), nil, nil, opts)
}

// Schedule calls POST /v2/threat-modeling/reports/schedule/. options may be nil.
func (s *ReportsService) Schedule(ctx context.Context, diagramID string, schedule any, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := merge(map[string]any{"diagram_id": diagramID, "schedule": schedule}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/reports/schedule/"), nil, body, opts)
}

// Analytics calls GET /v2/threat-modeling/reports/analytics/.
func (s *ReportsService) Analytics(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/reports/analytics/"), nil, nil, opts)
}

// ExportDiagram calls GET /v2/threat-modeling/diagrams/{diagramID}/export/{format}/ and
// returns the body as it is. format is "pdf", "json" or "csv"; empty means "pdf".
func (s *ReportsService) ExportDiagram(ctx context.Context, diagramID, format string, opts ...CallOption) ([]byte, error) {
	if format == "" {
		format = "pdf"
	}
	if format != "pdf" && format != "json" && format != "csv" {
		return nil, configErr("format must be pdf, json or csv")
	}
	return s.c.call(ctx, http.MethodGet, route("/v2/threat-modeling/diagrams/%s/export/%s/", diagramID, format), nil, nil, opts)
}
