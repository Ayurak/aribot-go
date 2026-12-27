package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// DeveloperService is Developer & API (/aribot-api/v1/developer/): API keys and usage.
//
// Creating API keys is not part of the SDK: create them in Aribot under
// Company Admin > Developer & API.
type DeveloperService struct{ c *Client }

// ListAPIKeys calls GET /v1/developer/api-keys/: the company's API keys (metadata only).
func (s *DeveloperService) ListAPIKeys(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/developer/api-keys/"), nil, nil, opts)
}

// RevokeAPIKey calls POST /v1/developer/api-keys/{keyID}/revoke/.
//
// Key management is for signed-in people: the server refuses this call when it is made with
// an API key. Use a JWT access token (ARIBOT_TOKEN).
func (s *DeveloperService) RevokeAPIKey(ctx context.Context, keyID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v1/developer/api-keys/%s/revoke/", keyID), nil, nil, opts)
}

// ListUsage calls GET /v1/developer/usage/: usage records, optionally for one key (apiKeyID)
// and the last days days. Empty and zero values are not sent.
func (s *DeveloperService) ListUsage(ctx context.Context, apiKeyID string, days int, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("api_key", apiKeyID).num("days", int64(days)).values()
	return s.c.raw(ctx, http.MethodGet, route("/v1/developer/usage/"), q, nil, opts)
}

// UsageStats calls GET /v1/developer/usage/stats/.
func (s *DeveloperService) UsageStats(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/developer/usage/stats/"), nil, nil, opts)
}

// RateLimitUsage calls GET /v1/developer/rate-limits/usage/: requests this minute, hour and
// day, optionally for one key.
func (s *DeveloperService) RateLimitUsage(ctx context.Context, apiKeyID string, opts ...CallOption) (map[string]any, error) {
	q := newParams().str("api_key", apiKeyID).values()
	return s.c.object(ctx, http.MethodGet, route("/v1/developer/rate-limits/usage/"), q, nil, opts)
}
