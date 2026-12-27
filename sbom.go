package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
)

// SBOMService is software bills of materials (/aribot-api/v2/sbom/).
type SBOMService struct{ c *Client }

// ListDocuments calls GET /v2/sbom/documents/. page 0 means 1; limit 0 is not sent.
func (s *SBOMService) ListDocuments(ctx context.Context, page, limit int, opts ...CallOption) (json.RawMessage, error) {
	return s.c.raw(ctx, http.MethodGet, route("/v2/sbom/documents/"), pageParams(page, limit), nil, opts)
}

// GetDocument calls GET /v2/sbom/documents/{documentID}/.
func (s *SBOMService) GetDocument(ctx context.Context, documentID string, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodGet, route("/v2/sbom/documents/%s/", documentID), nil, nil, opts)
}

// SBOMGenerateRequest is the input of SBOMService.Generate. Give either RepositoryURL or
// Files (dependency files such as requirements.txt or package.json). Empty fields are not
// sent.
type SBOMGenerateRequest struct {
	RepositoryURL  string
	PackageManager string
	// Format is the SBOM format, for example CycloneDX.
	Format      string
	ProjectName string
	Version     string
	// IncludeVulnerabilities nil leaves the server default.
	IncludeVulnerabilities *bool
	Files                  []UploadFile
}

// Generate calls POST /v2/sbom/generate/: it builds an SBOM from a repository URL or from
// uploaded dependency files, and the server stores it as a document (see ListDocuments).
// With Files the request is a multipart upload; otherwise it is JSON.
func (s *SBOMService) Generate(ctx context.Context, req SBOMGenerateRequest, opts ...CallOption) (map[string]any, error) {
	if req.RepositoryURL == "" && len(req.Files) == 0 {
		return nil, configErr("give a RepositoryURL or at least one file")
	}
	p := route("/v2/sbom/generate/")
	if len(req.Files) == 0 {
		body := map[string]any{"repository_url": req.RepositoryURL}
		if req.PackageManager != "" {
			body["package_manager"] = req.PackageManager
		}
		if req.Format != "" {
			body["format"] = req.Format
		}
		if req.ProjectName != "" {
			body["project_name"] = req.ProjectName
		}
		if req.Version != "" {
			body["version"] = req.Version
		}
		if req.IncludeVulnerabilities != nil {
			body["includeVulnerabilities"] = *req.IncludeVulnerabilities
		}
		return s.c.object(ctx, http.MethodPost, p, nil, body, opts)
	}
	fields := []formField{
		{"repository_url", req.RepositoryURL},
		{"package_manager", req.PackageManager},
		{"format", req.Format},
		{"project_name", req.ProjectName},
		{"version", req.Version},
	}
	if req.IncludeVulnerabilities != nil {
		fields = append(fields, formField{"includeVulnerabilities", strconv.FormatBool(*req.IncludeVulnerabilities)})
	}
	data, err := s.c.upload(ctx, p, fields, "files", req.Files, opts)
	if err != nil {
		return nil, err
	}
	return decodeObject(http.MethodPost, p.path, data)
}
