package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// MarketplaceService is the architecture template marketplace.
type MarketplaceService struct{ c *Client }

// Templates calls GET /v2/marketplace/templates/. Empty filters are not sent; page 0 means 1
// and limit 0 is not sent.
func (s *MarketplaceService) Templates(ctx context.Context, category, search string, page, limit int, opts ...CallOption) (json.RawMessage, error) {
	q := pageParams(page, limit)
	if category != "" {
		q.Set("category", category)
	}
	if search != "" {
		q.Set("search", search)
	}
	return s.c.raw(ctx, http.MethodGet, route("/v2/marketplace/templates/"), q, nil, opts)
}

// Categories calls GET /v2/marketplace/categories/.
func (s *MarketplaceService) Categories(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/marketplace/categories/"), nil, nil, opts)
}

// Featured calls GET /v2/marketplace/featured/.
func (s *MarketplaceService) Featured(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/marketplace/featured/"), nil, nil, opts)
}
