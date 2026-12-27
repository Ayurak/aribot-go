package aribot

import (
	"context"
	"net/http"
)

// MAESTROService is MAESTRO (agentic AI threat modelling) and threat prioritisation for a
// diagram. Every options map is sent as the JSON body and may be nil.
type MAESTROService struct{ c *Client }

// Process calls POST /v2/threat-modeling/diagrams/{diagramID}/process-maestro/.
func (s *MAESTROService) Process(ctx context.Context, diagramID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/process-maestro/", diagramID), nil, orEmpty(options), opts)
}

// CalculateRiskScores calls POST /v2/threat-modeling/diagrams/{diagramID}/risk-scores/: it
// computes the scores (the route accepts POST only).
func (s *MAESTROService) CalculateRiskScores(ctx context.Context, diagramID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/risk-scores/", diagramID), nil, orEmpty(options), opts)
}

// GenerateSecurityRequirements calls POST
// /v2/threat-modeling/diagrams/{diagramID}/generate-security-requirements/ (diagram UUID).
func (s *MAESTROService) GenerateSecurityRequirements(ctx context.Context, diagramID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/generate-security-requirements/", diagramID), nil, orEmpty(options), opts)
}

// RefreshPriorities calls POST /v2/threat-modeling/diagrams/{diagramID}/refresh-priorities/.
func (s *MAESTROService) RefreshPriorities(ctx context.Context, diagramID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/refresh-priorities/", diagramID), nil, orEmpty(options), opts)
}

// EstimateRefreshCost calls GET /v2/threat-modeling/diagrams/{diagramID}/refresh-priorities/estimate/.
func (s *MAESTROService) EstimateRefreshCost(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/diagrams/%s/refresh-priorities/estimate/", diagramID), nil, nil, opts)
}
