package aribot

import (
	"context"
	"net/http"
)

// EconomicsService is security economics: cost analysis and cloud pricing.
type EconomicsService struct{ c *Client }

// Dashboard calls GET /v2/threat-modeling/economics/dashboard/. period may be empty.
func (s *EconomicsService) Dashboard(ctx context.Context, period string, opts ...CallOption) (map[string]any, error) {
	q := newParams().str("period", period).values()
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/economics/dashboard/"), q, nil, opts)
}

// DiagramCostAnalysis calls GET /v2/threat-modeling/diagrams/{diagramID}/cost-analysis/.
func (s *EconomicsService) DiagramCostAnalysis(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/diagrams/%s/cost-analysis/", diagramID), nil, nil, opts)
}

// ComponentTypeCost calls GET /v2/threat-modeling/component-types/{componentTypeID}/cost-intelligence/
// (a numeric component type id).
func (s *EconomicsService) ComponentTypeCost(ctx context.Context, componentTypeID int64, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/component-types/%s/cost-intelligence/", itoa(componentTypeID)), nil, nil, opts)
}

// Pricing calls GET /v2/threat-modeling/economic-intelligence/pricing/: cloud pricing.
func (s *EconomicsService) Pricing(ctx context.Context, filters Filters, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/economic-intelligence/pricing/"), filters.addTo(nil), nil, opts)
}
