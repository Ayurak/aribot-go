package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// ThreatModelingService is threat modelling: diagrams, their threats and components.
type ThreatModelingService struct{ c *Client }

// AnalyzeDiagramOptions are the optional fields of ThreatModelingService.AnalyzeDiagram.
type AnalyzeDiagramOptions struct {
	// DiagramType is sent as the form field "type" when set.
	DiagramType string
	// AnalysisDepth is sent as "analysis_depth" when set.
	AnalysisDepth string
}

// AnalyzeDiagram calls POST /v2/threat-modeling/diagrams/upload-and-analyze/: it uploads a
// diagram file for analysis. It returns as soon as the server accepts the upload; poll Get
// for the status.
func (s *ThreatModelingService) AnalyzeDiagram(ctx context.Context, file UploadFile, o AnalyzeDiagramOptions, opts ...CallOption) (map[string]any, error) {
	p := route("/v2/threat-modeling/diagrams/upload-and-analyze/")
	fields := []formField{{"filename", baseName(file.Name)}, {"type", o.DiagramType}, {"analysis_depth", o.AnalysisDepth}}
	data, err := s.c.upload(ctx, p, fields, "file", []UploadFile{file}, opts)
	if err != nil {
		return nil, err
	}
	return decodeObject(http.MethodPost, p.path, data)
}

// DiagramListOptions narrows ThreatModelingService.List. Zero values are not sent, and Page 0
// means 1.
type DiagramListOptions struct {
	Page   int
	Limit  int
	Status string
	Search string
}

// List calls GET /v1/tm/diagrams/.
func (s *ThreatModelingService) List(ctx context.Context, o DiagramListOptions, opts ...CallOption) (json.RawMessage, error) {
	q := pageParams(o.Page, o.Limit)
	if o.Status != "" {
		q.Set("status", o.Status)
	}
	if o.Search != "" {
		q.Set("search", o.Search)
	}
	return s.c.raw(ctx, http.MethodGet, route("/v1/tm/diagrams/"), q, nil, opts)
}

// Get calls GET /v1/tm/diagrams/{diagramID}/ (a numeric id or a UUID).
func (s *ThreatModelingService) Get(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/tm/diagrams/%s/", diagramID), nil, nil, opts)
}

// Delete calls DELETE /v1/tm/diagrams/{diagramID}/.
func (s *ThreatModelingService) Delete(ctx context.Context, diagramID string, opts ...CallOption) error {
	return s.c.none(ctx, http.MethodDelete, route("/v1/tm/diagrams/%s/", diagramID), nil, nil, opts)
}

// GetThreats calls GET /v1/tm/diagrams/{diagramID}/threats/.
func (s *ThreatModelingService) GetThreats(ctx context.Context, diagramID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/tm/diagrams/%s/threats/", diagramID), nil, nil, opts)
}

// GetComponents calls GET /v1/tm/diagrams/{diagramID}/components/.
func (s *ThreatModelingService) GetComponents(ctx context.Context, diagramID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/tm/diagrams/%s/components/", diagramID), nil, nil, opts)
}

// AnalyzeAI calls POST /v2/threat-modeling/diagrams/{diagramID}/analyze-ai/: it runs the AI
// analysis on a diagram. analysisTypes may be nil.
func (s *ThreatModelingService) AnalyzeAI(ctx context.Context, diagramID string, analysisTypes []string, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if analysisTypes != nil {
		body["analysis_types"] = analysisTypes
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/analyze-ai/", diagramID), nil, body, opts)
}

// Dashboard calls GET /v1/tm/dashboard/posture/: the overall security posture.
func (s *ThreatModelingService) Dashboard(ctx context.Context, filters Filters, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/tm/dashboard/posture/"), filters.addTo(nil), nil, opts)
}
