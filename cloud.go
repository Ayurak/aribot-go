package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// CloudService is cloud security: connected accounts, scans and findings.
type CloudService struct{ c *Client }

// ListAccounts calls GET /v1/accounts/: the connected cloud accounts.
func (s *CloudService) ListAccounts(ctx context.Context, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/accounts/"), filters.addTo(nil), nil, opts)
}

// InitiateScan calls POST /v2/scans/initiate/: it starts a unified scan. scanType defaults to
// "platform"; config may be nil. To scan one account or diagram and poll a job, see
// ConnectorService.CreateScan.
func (s *CloudService) InitiateScan(ctx context.Context, scanType string, config map[string]any, opts ...CallOption) (map[string]any, error) {
	if scanType == "" {
		scanType = "platform"
	}
	body := map[string]any{"scan_type": scanType, "config": orEmpty(config)}
	return s.c.object(ctx, http.MethodPost, route("/v2/scans/initiate/"), nil, body, opts)
}

// ListScans calls GET /v2/compliances/scan/.
func (s *CloudService) ListScans(ctx context.Context, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/scan/"), filters.addTo(nil), nil, opts)
}

// GetScanResults calls GET /v2/compliances/scan/results/: the results of one scan, or the
// latest for a diagram. scanID and diagramUUID may be empty.
func (s *CloudService) GetScanResults(ctx context.Context, scanID, diagramUUID string, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	q := filters.addTo(newParams().str("scan_id", scanID).str("diagram_uuid", diagramUUID).values())
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/scan/results/"), q, nil, opts)
}

// ListFindings calls GET /v2/compliances/findings/.
func (s *CloudService) ListFindings(ctx context.Context, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/compliances/findings/"), filters.addTo(nil), nil, opts)
}

// GetFinding calls GET /v2/compliances/findings/{findingID}/.
func (s *CloudService) GetFinding(ctx context.Context, findingID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/findings/%s/", itoa(findingID)), nil, nil, opts)
}

// Dashboard calls GET /v2/compliances/dashboard/cloud-stats/: statistics per provider.
func (s *CloudService) Dashboard(ctx context.Context, filters Filters, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/compliances/dashboard/cloud-stats/"), filters.addTo(nil), nil, opts)
}
