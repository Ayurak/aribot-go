package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// DashboardService is the dashboard summaries.
type DashboardService struct{ c *Client }

// Overview calls GET /v2/dashboard/posture/: the overall security posture.
func (s *DashboardService) Overview(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/dashboard/posture/"), nil, nil, opts)
}

// RecentActivity calls GET /v1/tm/dashboard/recent-activity/. limit 0 is not sent.
func (s *DashboardService) RecentActivity(ctx context.Context, limit int, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().num("limit", int64(limit)).values()
	return s.c.raw(ctx, http.MethodGet, route("/v1/tm/dashboard/recent-activity/"), q, nil, opts)
}

// RiskSummary calls GET /v1/tm/dashboard/risk-summary/.
func (s *DashboardService) RiskSummary(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/tm/dashboard/risk-summary/"), nil, nil, opts)
}
