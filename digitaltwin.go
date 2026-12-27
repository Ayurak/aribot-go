package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// DigitalTwinService is the digital twin: cloud providers, resources and their mapping to
// diagram components (/aribot-api/v2/threat-modeling/digital-twin/).
type DigitalTwinService struct{ c *Client }

// Providers calls GET .../digital-twin/providers/.
func (s *DigitalTwinService) Providers(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/providers/"), nil, nil, opts)
}

// Resources calls GET .../digital-twin/available-resources/. Empty and zero filters are not
// sent.
func (s *DigitalTwinService) Resources(ctx context.Context, provider, resourceType string, limit int, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("provider", provider).str("resource_type", resourceType).num("limit", int64(limit)).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/available-resources/"), q, nil, opts)
}

// DiagramComponentStatus calls GET .../digital-twin/diagram/{diagramID}/component-status/.
func (s *DigitalTwinService) DiagramComponentStatus(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/diagram/%s/component-status/", diagramID), nil, nil, opts)
}

// MapComponent calls POST .../digital-twin/diagram/{diagramID}/map-component/.
func (s *DigitalTwinService) MapComponent(ctx context.Context, diagramID, componentID, resourceID string, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"component_id": componentID, "resource_id": resourceID}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/digital-twin/diagram/%s/map-component/", diagramID), nil, body, opts)
}

// UnmapComponent calls DELETE .../digital-twin/diagram/{diagramID}/component/{componentID}/.
func (s *DigitalTwinService) UnmapComponent(ctx context.Context, diagramID, componentID string, opts ...CallOption) error {
	return s.c.none(ctx, http.MethodDelete, route("/v2/threat-modeling/digital-twin/diagram/%s/component/%s/", diagramID, componentID), nil, nil, opts)
}

// SyncDiagramStatus calls POST .../digital-twin/diagram/{diagramID}/sync/.
func (s *DigitalTwinService) SyncDiagramStatus(ctx context.Context, diagramID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/digital-twin/diagram/%s/sync/", diagramID), nil, map[string]any{}, opts)
}

// ComponentStatus calls GET .../digital-twin/component-status/{componentID}/.
func (s *DigitalTwinService) ComponentStatus(ctx context.Context, componentID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/component-status/%s/", componentID), nil, nil, opts)
}

// Health calls GET .../digital-twin/health/.
func (s *DigitalTwinService) Health(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/health/"), nil, nil, opts)
}

// Analytics calls GET .../digital-twin/analytics/.
func (s *DigitalTwinService) Analytics(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/digital-twin/analytics/"), nil, nil, opts)
}

// SyncResources calls POST .../digital-twin/sync/ for one provider.
func (s *DigitalTwinService) SyncResources(ctx context.Context, providerID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/digital-twin/sync/"), nil, map[string]any{"provider_id": providerID}, opts)
}

// DiscoverResources calls POST .../digital-twin/discover/ for one provider.
func (s *DigitalTwinService) DiscoverResources(ctx context.Context, providerID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/digital-twin/discover/"), nil, map[string]any{"provider_id": providerID}, opts)
}
