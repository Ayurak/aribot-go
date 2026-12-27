package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// RedTeamService is red teaming: methodologies, simulations, threat intelligence and attack
// paths.
type RedTeamService struct{ c *Client }

// Methodologies calls GET /v2/threat-modeling/threat-engine/red-team/methodologies/.
func (s *RedTeamService) Methodologies(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/threat-engine/red-team/methodologies/"), nil, nil, opts)
}

// Simulations calls GET /v2/threat-modeling/threat-engine/red-team/simulations/. Empty and
// zero filters are not sent.
func (s *RedTeamService) Simulations(ctx context.Context, diagramID, status string, limit int, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("diagram_id", diagramID).str("status", status).num("limit", int64(limit)).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/threat-engine/red-team/simulations/"), q, nil, opts)
}

// Intelligence calls GET /v2/threat-modeling/threat-engine/threat-intelligence/.
func (s *RedTeamService) Intelligence(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/threat-modeling/threat-engine/threat-intelligence/"), nil, nil, opts)
}

// GenerateAttackPaths calls POST /v2/threat-modeling/diagrams/{diagramID}/generate-attack-paths/.
// depth may be empty; includeRemediations nil is not sent.
func (s *RedTeamService) GenerateAttackPaths(ctx context.Context, diagramID, depth string, includeRemediations *bool, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if depth != "" {
		body["depth"] = depth
	}
	if includeRemediations != nil {
		body["include_remediations"] = *includeRemediations
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/diagrams/%s/generate-attack-paths/", diagramID), nil, body, opts)
}

// AttackPaths calls GET /v2/threat-modeling/diagrams/{diagramID}/attack-paths/.
func (s *RedTeamService) AttackPaths(ctx context.Context, diagramID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/threat-modeling/diagrams/%s/attack-paths/", diagramID), nil, nil, opts)
}

// GenerateSecurityRequirements calls POST /v2/threat-modeling/threat-engine/security-requirements/:
// security requirements for a list of threats. threatContext is sent as "context" and may be
// nil.
func (s *RedTeamService) GenerateSecurityRequirements(ctx context.Context, threats []map[string]any, threatContext map[string]any, opts ...CallOption) (map[string]any, error) {
	if threats == nil {
		threats = []map[string]any{}
	}
	body := map[string]any{"threats": threats, "context": orEmpty(threatContext)}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/threat-engine/security-requirements/"), nil, body, opts)
}
