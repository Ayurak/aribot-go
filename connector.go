package aribot

import (
	"context"
	"net/http"
)

// ConnectorService is the connector API (/aribot-api/v2/connector/), the surface the hosted
// Aribot connector uses. These routes have no trailing slash.
type ConnectorService struct{ c *Client }

// Health calls GET /v2/connector/health: it checks the credential and the company it belongs
// to.
func (s *ConnectorService) Health(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/health"), nil, nil, opts)
}

// Status calls GET /v2/connector/status.
func (s *ConnectorService) Status(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/status"), nil, nil, opts)
}

// CreateCodeReview calls POST /v2/connector/code-review: it uploads source (one file or an
// archive such as .zip) for review. diagramID may be empty.
func (s *ConnectorService) CreateCodeReview(ctx context.Context, file UploadFile, diagramID string, opts ...CallOption) (map[string]any, error) {
	p := route("/v2/connector/code-review")
	data, err := s.c.upload(ctx, p, []formField{{"diagram_id", diagramID}}, "file", []UploadFile{file}, opts)
	if err != nil {
		return nil, err
	}
	return decodeObject(http.MethodPost, p.path, data)
}

// GetCodeReview calls GET /v2/connector/code-review/{scanID} (scanID is a UUID).
func (s *ConnectorService) GetCodeReview(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/code-review/%s", scanID), nil, nil, opts)
}

// CreateThreatModel calls POST /v2/connector/threat-model: it builds a threat model from
// nodes and edges. edges may be nil.
func (s *ConnectorService) CreateThreatModel(ctx context.Context, name string, nodes, edges []map[string]any, opts ...CallOption) (map[string]any, error) {
	if nodes == nil {
		nodes = []map[string]any{}
	}
	if edges == nil {
		edges = []map[string]any{}
	}
	body := map[string]any{"name": name, "nodes": nodes, "edges": edges}
	return s.c.object(ctx, http.MethodPost, route("/v2/connector/threat-model"), nil, body, opts)
}

// Insights calls GET /v2/connector/insights/{diagramID}.
func (s *ConnectorService) Insights(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/insights/%s", diagramID), nil, nil, opts)
}

// Workbench calls GET /v2/connector/workbench/{diagramID}: the diagram summary.
func (s *ConnectorService) Workbench(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/workbench/%s", diagramID), nil, nil, opts)
}

// ConnectorScanRequest is the input of ConnectorService.CreateScan. Set exactly one of
// AccountID and DiagramID. Empty fields are not sent.
type ConnectorScanRequest struct {
	AccountID      int64    `json:"account_id,omitempty"`
	DiagramID      string   `json:"diagram_id,omitempty"`
	ScanType       string   `json:"scan_type,omitempty"`
	Source         string   `json:"source,omitempty"`
	SeverityFilter []string `json:"severity_filter,omitempty"`
	SimulationMode *bool    `json:"simulation_mode,omitempty"`
	Frameworks     []any    `json:"frameworks,omitempty"`
}

// CreateScan calls POST /v2/connector/scan: it starts a platform or cloud scan for one target
// (an account or a diagram) and returns a job id; poll ScanJob. The server honours
// Idempotency-Key, so WithIdempotencyKey makes this call safe to retry.
func (s *ConnectorService) CreateScan(ctx context.Context, req ConnectorScanRequest, opts ...CallOption) (map[string]any, error) {
	if (req.AccountID > 0) == (req.DiagramID != "") {
		return nil, configErr("set exactly one of AccountID or DiagramID")
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/connector/scan"), nil, req, opts)
}

// ScanJob calls GET /v2/connector/scan/job/{jobID}.
func (s *ConnectorService) ScanJob(ctx context.Context, jobID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/scan/job/%s", jobID), nil, nil, opts)
}

// GetScan calls GET /v2/connector/scan/{scanID}.
func (s *ConnectorService) GetScan(ctx context.Context, scanID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/connector/scan/%s", itoa(scanID)), nil, nil, opts)
}
