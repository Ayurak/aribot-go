package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
)

// CodeReviewService is code review (/aribot-api/v2/code-review/): scan code against the
// threat model.
type CodeReviewService struct{ c *Client }

// CreateRepositoryRequest is the input of CodeReviewService.CreateRepository.
type CreateRepositoryRequest struct {
	Name string
	// Provider is github, gitlab, bitbucket, azure_devops, aws_codecommit, gcp_source or
	// upload. Empty means upload.
	Provider string
	// URL is the repository URL. Empty is not sent.
	URL string
	// Branch defaults to main.
	Branch string
}

// CreateRepository calls POST /v2/code-review/repositories/: it registers a code source.
func (s *CodeReviewService) CreateRepository(ctx context.Context, req CreateRepositoryRequest, opts ...CallOption) (map[string]any, error) {
	provider := req.Provider
	if provider == "" {
		provider = "upload"
	}
	branch := req.Branch
	if branch == "" {
		branch = "main"
	}
	body := map[string]any{"name": req.Name, "provider": provider, "branch": branch}
	if req.URL != "" {
		body["url"] = req.URL
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/code-review/repositories/"), nil, body, opts)
}

// ListRepositories calls GET /v2/code-review/repositories/.
func (s *CodeReviewService) ListRepositories(ctx context.Context, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/code-review/repositories/"), nil, nil, opts)
}

// CreateCodeScanRequest is the input of CodeReviewService.CreateScan. Empty fields are not
// sent, except ScanType, which defaults to "full".
type CreateCodeScanRequest struct {
	RepositoryID string
	ScanType     string
	DiagramID    string
	TeamID       string
}

// CreateScan calls POST /v2/code-review/scans/: it creates a scan record (status "pending").
// Then upload files with UploadFiles, or start it with StartScan.
func (s *CodeReviewService) CreateScan(ctx context.Context, req CreateCodeScanRequest, opts ...CallOption) (map[string]any, error) {
	scanType := req.ScanType
	if scanType == "" {
		scanType = "full"
	}
	body := map[string]any{"scan_type": scanType}
	if req.RepositoryID != "" {
		body["repository"] = req.RepositoryID
	}
	if req.DiagramID != "" {
		body["diagram_id"] = req.DiagramID
	}
	if req.TeamID != "" {
		body["team_id"] = req.TeamID
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/code-review/scans/"), nil, body, opts)
}

// ListScans calls GET /v2/code-review/scans/ with optional filters.
func (s *CodeReviewService) ListScans(ctx context.Context, filters Filters, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/code-review/scans/"), filters.addTo(nil), nil, opts)
}

// GetScan calls GET /v2/code-review/scans/{scanID}/: status, summary and issues.
func (s *CodeReviewService) GetScan(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/code-review/scans/%s/", scanID), nil, nil, opts)
}

// StartScan calls POST /v2/code-review/scans/{scanID}/start/: it dispatches the review. It is
// also the way to run a review again.
func (s *CodeReviewService) StartScan(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/code-review/scans/%s/start/", scanID), nil, nil, opts)
}

// UploadFiles calls POST /v2/code-review/scans/{scanID}/upload/: a multipart upload of source
// files (form field "files").
func (s *CodeReviewService) UploadFiles(ctx context.Context, scanID string, files []UploadFile, opts ...CallOption) (map[string]any, error) {
	p := route("/v2/code-review/scans/%s/upload/", scanID)
	data, err := s.c.upload(ctx, p, nil, "files", files, opts)
	if err != nil {
		return nil, err
	}
	return decodeObject(http.MethodPost, p.path, data)
}

// VerifyAllThreats calls POST /v2/code-review/scans/{scanID}/verify-all-threats/: it verifies
// every diagram threat against the code. force re-verifies threats already verified.
func (s *CodeReviewService) VerifyAllThreats(ctx context.Context, scanID string, force bool, opts ...CallOption) (map[string]any, error) {
	var q url.Values
	if force {
		q = url.Values{"force": {"true"}}
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/code-review/scans/%s/verify-all-threats/", scanID), q, nil, opts)
}

// Traceability calls GET /v2/code-review/scans/{scanID}/traceability/: the architecture, code
// and compliance matrix with its findings. scope defaults to "scan"; diagramID may be empty.
func (s *CodeReviewService) Traceability(ctx context.Context, scanID, scope, diagramID string, opts ...CallOption) (map[string]any, error) {
	if scope == "" {
		scope = "scan"
	}
	q := newParams().str("scope", scope).str("diagram_id", diagramID).values()
	return s.c.object(ctx, http.MethodGet, route("/v2/code-review/scans/%s/traceability/", scanID), q, nil, opts)
}

// GenerateThreatFix calls POST /v2/code-review/scans/{scanID}/threats/{threatID}/generate-fix/.
// options is sent as the JSON body and may be nil.
func (s *CodeReviewService) GenerateThreatFix(ctx context.Context, scanID, threatID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/code-review/scans/%s/threats/%s/generate-fix/", scanID, threatID), nil, orEmpty(options), opts)
}

// ThreatVerifications calls GET /v2/code-review/threat-verifications/: per-threat code
// verification records. Both filters may be empty.
func (s *CodeReviewService) ThreatVerifications(ctx context.Context, diagramID, threatID string, opts ...CallOption) (json.RawMessage, error) {
	q := newParams().str("diagram_id", diagramID).str("threat", threatID).values()
	return s.c.raw(ctx, http.MethodGet, route("/v2/code-review/threat-verifications/"), q, nil, opts)
}
