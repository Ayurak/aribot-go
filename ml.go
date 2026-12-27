package aribot

import (
	"context"
	"net/http"
)

// MLService is machine-learning threat predictions. Every options or data map is sent as
// the JSON body and may be nil.
type MLService struct{ c *Client }

// Predict calls POST /v2/threat-modeling/diagrams/{diagramID}/ml-predictions/ (a numeric
// diagram id; the route accepts POST only).
func (s *MLService) Predict(ctx context.Context, diagramID int64, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/ml-predictions/", itoa(diagramID)), nil, orEmpty(options), opts)
}

// AnalyzePatterns calls POST /v2/threat-modeling/ml/analyze-patterns/.
func (s *MLService) AnalyzePatterns(ctx context.Context, data map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ml/analyze-patterns/"), nil, orEmpty(data), opts)
}

// ModelPerformance calls GET /v2/threat-modeling/ml/model-performance/.
func (s *MLService) ModelPerformance(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/ml/model-performance/"), nil, nil, opts)
}

// TrainModels calls POST /v2/threat-modeling/ml/train-models/.
func (s *MLService) TrainModels(ctx context.Context, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ml/train-models/"), nil, orEmpty(options), opts)
}

// EnsemblePredict calls POST /v2/threat-modeling/ml/ensemble-predict/.
func (s *MLService) EnsemblePredict(ctx context.Context, data map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ml/ensemble-predict/"), nil, orEmpty(data), opts)
}
