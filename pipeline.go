package aribot

import (
	"context"
	"encoding/json"
	"net/http"
)

// PipelineService is pipeline security (/aribot-api/v1/pipeline/): projects, scans, findings
// and security gates for CI/CD.
type PipelineService struct{ c *Client }

// CreateProjectRequest is the input of PipelineService.CreateProject. Extra holds any other
// fields the server accepts; the named fields win over Extra.
type CreateProjectRequest struct {
	Name          string
	RepositoryURL string
	// DefaultBranch defaults to main.
	DefaultBranch string
	ScanTypes     []string
	Extra         map[string]any
}

// CreateProject calls POST /v1/pipeline/projects/.
func (s *PipelineService) CreateProject(ctx context.Context, req CreateProjectRequest, opts ...CallOption) (map[string]any, error) {
	branch := req.DefaultBranch
	if branch == "" {
		branch = "main"
	}
	body := map[string]any{"name": req.Name, "default_branch": branch}
	if req.RepositoryURL != "" {
		body["repository_url"] = req.RepositoryURL
	}
	if req.ScanTypes != nil {
		body["scan_types"] = req.ScanTypes
	}
	return s.c.object(ctx, http.MethodPost, route("/v1/pipeline/projects/"), nil, merge(body, req.Extra), opts)
}

// ListProjects calls GET /v1/pipeline/projects/. page 0 means 1; limit 0 is not sent.
func (s *PipelineService) ListProjects(ctx context.Context, page, limit int, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/projects/"), pageParams(page, limit), nil, opts)
}

// GetProject calls GET /v1/pipeline/projects/{projectID}/.
func (s *PipelineService) GetProject(ctx context.Context, projectID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/pipeline/projects/%s/", projectID), nil, nil, opts)
}

// DeleteProject calls DELETE /v1/pipeline/projects/{projectID}/.
func (s *PipelineService) DeleteProject(ctx context.Context, projectID string, opts ...CallOption) error {
	return s.c.none(ctx, http.MethodDelete, route("/v1/pipeline/projects/%s/", projectID), nil, nil, opts)
}

// PipelineScanRequest is the input of PipelineService.Scan. Empty fields are not sent. Extra
// holds any other fields the server accepts; the named fields win over Extra.
type PipelineScanRequest struct {
	CommitSHA     string
	Branch        string
	PullRequestID string
	Extra         map[string]any
}

// Scan calls POST /v1/pipeline/projects/{projectID}/scan/: it starts a scan of the project.
func (s *PipelineService) Scan(ctx context.Context, projectID string, req PipelineScanRequest, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if req.CommitSHA != "" {
		body["commit_sha"] = req.CommitSHA
	}
	if req.Branch != "" {
		body["branch"] = req.Branch
	}
	if req.PullRequestID != "" {
		body["pull_request_id"] = req.PullRequestID
	}
	return s.c.object(ctx, http.MethodPost, route("/v1/pipeline/projects/%s/scan/", projectID), nil, merge(body, req.Extra), opts)
}

// ProjectScans calls GET /v1/pipeline/projects/{projectID}/scans/.
func (s *PipelineService) ProjectScans(ctx context.Context, projectID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/projects/%s/scans/", projectID), nil, nil, opts)
}

// ListScans calls GET /v1/pipeline/scans/ (read only). page 0 means 1; limit 0 is not sent.
func (s *PipelineService) ListScans(ctx context.Context, page, limit int, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/scans/"), pageParams(page, limit), nil, opts)
}

// GetScan calls GET /v1/pipeline/scans/{scanID}/.
func (s *PipelineService) GetScan(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/pipeline/scans/%s/", scanID), nil, nil, opts)
}

// GetResults calls GET /v1/pipeline/scans/{scanID}/results/: the scan's findings.
func (s *PipelineService) GetResults(ctx context.Context, scanID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/scans/%s/results/", scanID), nil, nil, opts)
}

// GetVulnerabilities calls GET /v1/pipeline/scans/{scanID}/vulnerabilities/.
func (s *PipelineService) GetVulnerabilities(ctx context.Context, scanID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/scans/%s/vulnerabilities/", scanID), nil, nil, opts)
}

// GetGateResults calls GET /v1/pipeline/scans/{scanID}/gate_results/. overall_passed is null
// when no gate was evaluated.
func (s *PipelineService) GetGateResults(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/pipeline/scans/%s/gate_results/", scanID), nil, nil, opts)
}

// GetSBOM calls GET /v1/pipeline/scans/{scanID}/sbom/.
func (s *PipelineService) GetSBOM(ctx context.Context, scanID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/pipeline/scans/%s/sbom/", scanID), nil, nil, opts)
}

// UpdateVulnerability calls PATCH /v1/pipeline/vulnerabilities/{vulnerabilityID}/: triage one
// finding, for example its status.
func (s *PipelineService) UpdateVulnerability(ctx context.Context, vulnerabilityID string, fields map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPatch, route("/v1/pipeline/vulnerabilities/%s/", vulnerabilityID), nil, orEmpty(fields), opts)
}

// ListSecurityGates calls GET /v1/pipeline/projects/{projectID}/security_gates/: the project's
// enabled gates.
func (s *PipelineService) ListSecurityGates(ctx context.Context, projectID string, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v1/pipeline/projects/%s/security_gates/", projectID), nil, nil, opts)
}

// UpdateSecurityGate calls PATCH /v1/pipeline/security-gates/{gateID}/: change a gate's
// settings.
func (s *PipelineService) UpdateSecurityGate(ctx context.Context, gateID string, fields map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPatch, route("/v1/pipeline/security-gates/%s/", gateID), nil, orEmpty(fields), opts)
}

// Stats calls GET /v1/pipeline/stats/.
func (s *PipelineService) Stats(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v1/pipeline/stats/"), nil, nil, opts)
}
