package aribot

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// ignore drops a call's result and keeps its error.
func ignore(_ any, err error) error { return err }

type routeCase struct {
	name   string // "<Client field>.<Method>", or "Client.<Method>"
	method string
	path   string // without /aribot-api
	query  string // "" means not checked
	call   func(c *Client) error
}

func file(name, content string) UploadFile {
	return UploadFile{Name: name, Content: strings.NewReader(content)}
}

func routeCases() []routeCase {
	ctx := context.Background()
	yes := true
	return []routeCase{
		// Client
		{"Client.Health", "GET", "/health/", "", func(c *Client) error { return ignore(c.Health(ctx)) }},
		{"Client.Me", "GET", "/v1/users/me/", "", func(c *Client) error { return ignore(c.Me(ctx)) }},
		{"Client.Usage", "GET", "/v1/developer/rate-limits/usage/", "", func(c *Client) error { return ignore(c.Usage(ctx)) }},

		// Gates
		{"Gates.Decide", "POST", "/v2/gates/decide/", "", func(c *Client) error {
			return ignore(c.Gates.Decide(ctx, GateDecideRequest{GateConfigID: 1, Gate: "build", HeadSHA: "ab12"}))
		}},
		{"Gates.FeedbackFile", "POST", "/v2/gates/feedback/file/", "", func(c *Client) error {
			return ignore(c.Gates.FeedbackFile(ctx, 1, "a.go", [][2]int{{1, 2}}))
		}},
		{"Gates.Fix", "GET", "/v2/gates/fix/F-1/", "", func(c *Client) error { return ignore(c.Gates.Fix(ctx, "F-1")) }},
		{"Gates.GateRuns", "GET", "/v2/gates/gate-runs/", "gate_config=3&head_sha=ab12&pr=7", func(c *Client) error {
			return ignore(c.Gates.GateRuns(ctx, GateRunsFilter{HeadSHA: "ab12", PullRequest: 7, GateConfigID: 3}))
		}},
		{"Gates.ListGateConfigs", "GET", "/v2/gates/gate-configs/", "", func(c *Client) error { return ignore(c.Gates.ListGateConfigs(ctx)) }},
		{"Gates.ListRules", "GET", "/v2/gates/rules/", "kind=secret&library=true", func(c *Client) error {
			return ignore(c.Gates.ListRules(ctx, "secret", &yes))
		}},
		{"Gates.ActiveRuleSet", "GET", "/v2/gates/rule-sets/active/", "", func(c *Client) error { return ignore(c.Gates.ActiveRuleSet(ctx)) }},

		// Gateway
		{"Gateway.Decide", "POST", "/v2/gateway/decide/", "", func(c *Client) error {
			return ignore(c.Gateway.Decide(ctx, AgentDecideRequest{Tool: "crm.read_contact"}))
		}},

		// Connector (no trailing slash)
		{"Connector.Health", "GET", "/v2/connector/health", "", func(c *Client) error { return ignore(c.Connector.Health(ctx)) }},
		{"Connector.Status", "GET", "/v2/connector/status", "", func(c *Client) error { return ignore(c.Connector.Status(ctx)) }},
		{"Connector.CreateCodeReview", "POST", "/v2/connector/code-review", "", func(c *Client) error {
			return ignore(c.Connector.CreateCodeReview(ctx, file("src.zip", "zip"), "42"))
		}},
		{"Connector.GetCodeReview", "GET", "/v2/connector/code-review/u-1", "", func(c *Client) error { return ignore(c.Connector.GetCodeReview(ctx, "u-1")) }},
		{"Connector.CreateThreatModel", "POST", "/v2/connector/threat-model", "", func(c *Client) error {
			return ignore(c.Connector.CreateThreatModel(ctx, "m", []map[string]any{{"id": "n1"}}, nil))
		}},
		{"Connector.Insights", "GET", "/v2/connector/insights/d1", "", func(c *Client) error { return ignore(c.Connector.Insights(ctx, "d1")) }},
		{"Connector.Workbench", "GET", "/v2/connector/workbench/d1", "", func(c *Client) error { return ignore(c.Connector.Workbench(ctx, "d1")) }},
		{"Connector.CreateScan", "POST", "/v2/connector/scan", "", func(c *Client) error {
			return ignore(c.Connector.CreateScan(ctx, ConnectorScanRequest{AccountID: 3}))
		}},
		{"Connector.ScanJob", "GET", "/v2/connector/scan/job/j1", "", func(c *Client) error { return ignore(c.Connector.ScanJob(ctx, "j1")) }},
		{"Connector.GetScan", "GET", "/v2/connector/scan/5", "", func(c *Client) error { return ignore(c.Connector.GetScan(ctx, 5)) }},

		// CodeReview
		{"CodeReview.CreateRepository", "POST", "/v2/code-review/repositories/", "", func(c *Client) error {
			return ignore(c.CodeReview.CreateRepository(ctx, CreateRepositoryRequest{Name: "r"}))
		}},
		{"CodeReview.ListRepositories", "GET", "/v2/code-review/repositories/", "", func(c *Client) error { return ignore(c.CodeReview.ListRepositories(ctx)) }},
		{"CodeReview.CreateScan", "POST", "/v2/code-review/scans/", "", func(c *Client) error {
			return ignore(c.CodeReview.CreateScan(ctx, CreateCodeScanRequest{RepositoryID: "r1"}))
		}},
		{"CodeReview.ListScans", "GET", "/v2/code-review/scans/", "status=done", func(c *Client) error {
			return ignore(c.CodeReview.ListScans(ctx, Filters{"status": "done"}))
		}},
		{"CodeReview.GetScan", "GET", "/v2/code-review/scans/s1/", "", func(c *Client) error { return ignore(c.CodeReview.GetScan(ctx, "s1")) }},
		{"CodeReview.StartScan", "POST", "/v2/code-review/scans/s1/start/", "", func(c *Client) error { return ignore(c.CodeReview.StartScan(ctx, "s1")) }},
		{"CodeReview.UploadFiles", "POST", "/v2/code-review/scans/s1/upload/", "", func(c *Client) error {
			return ignore(c.CodeReview.UploadFiles(ctx, "s1", []UploadFile{file("main.go", "package main")}))
		}},
		{"CodeReview.VerifyAllThreats", "POST", "/v2/code-review/scans/s1/verify-all-threats/", "force=true", func(c *Client) error {
			return ignore(c.CodeReview.VerifyAllThreats(ctx, "s1", true))
		}},
		{"CodeReview.Traceability", "GET", "/v2/code-review/scans/s1/traceability/", "scope=scan", func(c *Client) error {
			return ignore(c.CodeReview.Traceability(ctx, "s1", "", ""))
		}},
		{"CodeReview.GenerateThreatFix", "POST", "/v2/code-review/scans/s1/threats/t1/generate-fix/", "", func(c *Client) error {
			return ignore(c.CodeReview.GenerateThreatFix(ctx, "s1", "t1", nil))
		}},
		{"CodeReview.ThreatVerifications", "GET", "/v2/code-review/threat-verifications/", "diagram_id=d1&threat=t1", func(c *Client) error {
			return ignore(c.CodeReview.ThreatVerifications(ctx, "d1", "t1"))
		}},

		// Pipeline
		{"Pipeline.CreateProject", "POST", "/v1/pipeline/projects/", "", func(c *Client) error {
			return ignore(c.Pipeline.CreateProject(ctx, CreateProjectRequest{Name: "p"}))
		}},
		{"Pipeline.ListProjects", "GET", "/v1/pipeline/projects/", "page=1", func(c *Client) error { return ignore(c.Pipeline.ListProjects(ctx, 0, 0)) }},
		{"Pipeline.GetProject", "GET", "/v1/pipeline/projects/p1/", "", func(c *Client) error { return ignore(c.Pipeline.GetProject(ctx, "p1")) }},
		{"Pipeline.DeleteProject", "DELETE", "/v1/pipeline/projects/p1/", "", func(c *Client) error { return c.Pipeline.DeleteProject(ctx, "p1") }},
		{"Pipeline.Scan", "POST", "/v1/pipeline/projects/p1/scan/", "", func(c *Client) error {
			return ignore(c.Pipeline.Scan(ctx, "p1", PipelineScanRequest{CommitSHA: "ab12"}))
		}},
		{"Pipeline.ProjectScans", "GET", "/v1/pipeline/projects/p1/scans/", "", func(c *Client) error { return ignore(c.Pipeline.ProjectScans(ctx, "p1")) }},
		{"Pipeline.ListScans", "GET", "/v1/pipeline/scans/", "limit=10&page=2", func(c *Client) error { return ignore(c.Pipeline.ListScans(ctx, 2, 10)) }},
		{"Pipeline.GetScan", "GET", "/v1/pipeline/scans/s1/", "", func(c *Client) error { return ignore(c.Pipeline.GetScan(ctx, "s1")) }},
		{"Pipeline.GetResults", "GET", "/v1/pipeline/scans/s1/results/", "", func(c *Client) error { return ignore(c.Pipeline.GetResults(ctx, "s1")) }},
		{"Pipeline.GetVulnerabilities", "GET", "/v1/pipeline/scans/s1/vulnerabilities/", "", func(c *Client) error { return ignore(c.Pipeline.GetVulnerabilities(ctx, "s1")) }},
		{"Pipeline.GetGateResults", "GET", "/v1/pipeline/scans/s1/gate_results/", "", func(c *Client) error { return ignore(c.Pipeline.GetGateResults(ctx, "s1")) }},
		{"Pipeline.GetSBOM", "GET", "/v1/pipeline/scans/s1/sbom/", "", func(c *Client) error { return ignore(c.Pipeline.GetSBOM(ctx, "s1")) }},
		{"Pipeline.UpdateVulnerability", "PATCH", "/v1/pipeline/vulnerabilities/v1/", "", func(c *Client) error {
			return ignore(c.Pipeline.UpdateVulnerability(ctx, "v1", map[string]any{"status": "accepted"}))
		}},
		{"Pipeline.ListSecurityGates", "GET", "/v1/pipeline/projects/p1/security_gates/", "", func(c *Client) error { return ignore(c.Pipeline.ListSecurityGates(ctx, "p1")) }},
		{"Pipeline.UpdateSecurityGate", "PATCH", "/v1/pipeline/security-gates/g1/", "", func(c *Client) error {
			return ignore(c.Pipeline.UpdateSecurityGate(ctx, "g1", map[string]any{"enabled": true}))
		}},
		{"Pipeline.Stats", "GET", "/v1/pipeline/stats/", "", func(c *Client) error { return ignore(c.Pipeline.Stats(ctx)) }},

		// Developer
		{"Developer.ListAPIKeys", "GET", "/v1/developer/api-keys/", "", func(c *Client) error { return ignore(c.Developer.ListAPIKeys(ctx)) }},
		{"Developer.RevokeAPIKey", "POST", "/v1/developer/api-keys/k1/revoke/", "", func(c *Client) error { return ignore(c.Developer.RevokeAPIKey(ctx, "k1")) }},
		{"Developer.ListUsage", "GET", "/v1/developer/usage/", "api_key=k1&days=7", func(c *Client) error { return ignore(c.Developer.ListUsage(ctx, "k1", 7)) }},
		{"Developer.UsageStats", "GET", "/v1/developer/usage/stats/", "", func(c *Client) error { return ignore(c.Developer.UsageStats(ctx)) }},
		{"Developer.RateLimitUsage", "GET", "/v1/developer/rate-limits/usage/", "", func(c *Client) error { return ignore(c.Developer.RateLimitUsage(ctx, "")) }},

		// ThreatModeling
		{"ThreatModeling.AnalyzeDiagram", "POST", "/v2/threat-modeling/diagrams/upload-and-analyze/", "", func(c *Client) error {
			return ignore(c.ThreatModeling.AnalyzeDiagram(ctx, file("arch.png", "png"), AnalyzeDiagramOptions{AnalysisDepth: "deep"}))
		}},
		{"ThreatModeling.List", "GET", "/v1/tm/diagrams/", "page=1&status=done", func(c *Client) error {
			return ignore(c.ThreatModeling.List(ctx, DiagramListOptions{Status: "done"}))
		}},
		{"ThreatModeling.Get", "GET", "/v1/tm/diagrams/d1/", "", func(c *Client) error { return ignore(c.ThreatModeling.Get(ctx, "d1")) }},
		{"ThreatModeling.Delete", "DELETE", "/v1/tm/diagrams/d1/", "", func(c *Client) error { return c.ThreatModeling.Delete(ctx, "d1") }},
		{"ThreatModeling.GetThreats", "GET", "/v1/tm/diagrams/d1/threats/", "", func(c *Client) error { return ignore(c.ThreatModeling.GetThreats(ctx, "d1")) }},
		{"ThreatModeling.GetComponents", "GET", "/v1/tm/diagrams/d1/components/", "", func(c *Client) error { return ignore(c.ThreatModeling.GetComponents(ctx, "d1")) }},
		{"ThreatModeling.AnalyzeAI", "POST", "/v2/threat-modeling/diagrams/d1/analyze-ai/", "", func(c *Client) error { return ignore(c.ThreatModeling.AnalyzeAI(ctx, "d1", nil)) }},
		{"ThreatModeling.Dashboard", "GET", "/v1/tm/dashboard/posture/", "", func(c *Client) error { return ignore(c.ThreatModeling.Dashboard(ctx, nil)) }},

		// Compliance
		{"Compliance.Scan", "POST", "/v2/compliances/diagram-compliance/d1/scan/", "", func(c *Client) error {
			return ignore(c.Compliance.Scan(ctx, "d1", []string{"ISO27001"}, &yes))
		}},
		{"Compliance.ListScans", "GET", "/v2/compliances/diagram-compliance/d1/scans/", "", func(c *Client) error { return ignore(c.Compliance.ListScans(ctx, "d1")) }},
		{"Compliance.GetReport", "GET", "/v1/compliance-reporting/diagrams/d1/frameworks/f1/report/", "", func(c *Client) error {
			return ignore(c.Compliance.GetReport(ctx, "d1", "f1"))
		}},
		{"Compliance.ListFrameworks", "GET", "/v1/compliance-reporting/diagrams/d1/frameworks/", "", func(c *Client) error { return ignore(c.Compliance.ListFrameworks(ctx, "d1")) }},
		{"Compliance.ListFrameworkRegistry", "GET", "/v2/compliances/frameworks/", "", func(c *Client) error { return ignore(c.Compliance.ListFrameworkRegistry(ctx)) }},
		{"Compliance.ListStandards", "GET", "/v2/compliances/standards/", "", func(c *Client) error { return ignore(c.Compliance.ListStandards(ctx)) }},
		{"Compliance.GetStandard", "GET", "/v2/compliances/standards/st1/", "", func(c *Client) error { return ignore(c.Compliance.GetStandard(ctx, "st1")) }},
		{"Compliance.ListControls", "GET", "/v2/compliances/standards/st1/controls/", "category=iam", func(c *Client) error {
			return ignore(c.Compliance.ListControls(ctx, "st1", "iam"))
		}},
		{"Compliance.CreateCustomStandard", "POST", "/v2/compliances/standards/create_custom/", "", func(c *Client) error {
			return ignore(c.Compliance.CreateCustomStandard(ctx, CustomStandardRequest{Name: "Internal"}))
		}},
		{"Compliance.Dashboard", "GET", "/v2/compliances/dashboard/top-assets/", "", func(c *Client) error {
			return ignore(c.Compliance.Dashboard(ctx, "top-assets", nil))
		}},

		// Remediation
		{"Remediation.List", "GET", "/v2/compliances/remediation/", "limit=50", func(c *Client) error {
			return ignore(c.Remediation.List(ctx, RemediationListOptions{}))
		}},
		{"Remediation.Get", "GET", "/v2/compliances/remediation/r1/", "", func(c *Client) error { return ignore(c.Remediation.Get(ctx, "r1")) }},
		{"Remediation.GenerateForPolicy", "POST", "/v2/compliances/remediation/generate_for_policy/", "", func(c *Client) error {
			return ignore(c.Remediation.GenerateForPolicy(ctx, "pol-1", 3, "", nil))
		}},
		{"Remediation.GenerateForScanResults", "POST", "/v2/compliances/remediation/generate_for_scan_results/", "", func(c *Client) error {
			return ignore(c.Remediation.GenerateForScanResults(ctx, ScanResultsRemediationRequest{AccountID: 3, ScanID: 9}))
		}},
		{"Remediation.GenerateForViolations", "POST", "/v2/compliances/remediation/generate_for_violations/", "", func(c *Client) error {
			return ignore(c.Remediation.GenerateForViolations(ctx, 3, "high", "", 0))
		}},
		{"Remediation.MarkStatus", "POST", "/v2/compliances/remediation/r1/mark_status/", "", func(c *Client) error {
			return ignore(c.Remediation.MarkStatus(ctx, "r1", "done", ""))
		}},
		{"Remediation.Regenerate", "POST", "/v2/compliances/remediation/r1/regenerate/", "", func(c *Client) error {
			return ignore(c.Remediation.Regenerate(ctx, "r1", nil))
		}},
		{"Remediation.Stats", "GET", "/v2/compliances/remediation/stats/", "account_id=3", func(c *Client) error { return ignore(c.Remediation.Stats(ctx, 3)) }},
		{"Remediation.BySeverity", "GET", "/v2/compliances/remediation/by_severity/", "", func(c *Client) error { return ignore(c.Remediation.BySeverity(ctx, 0)) }},
		{"Remediation.ByPolicy", "GET", "/v2/compliances/remediation/by_policy/", "", func(c *Client) error { return ignore(c.Remediation.ByPolicy(ctx, 0)) }},
		{"Remediation.ViolationsSummary", "GET", "/v2/compliances/remediation/violations_summary/", "account_id=3", func(c *Client) error {
			return ignore(c.Remediation.ViolationsSummary(ctx, 3))
		}},
		{"Remediation.ForStandard", "GET", "/v2/compliances/remediation/for_standard/", "account_id=3&standard_id=st1", func(c *Client) error {
			return ignore(c.Remediation.ForStandard(ctx, "st1", 3))
		}},

		// Cloud
		{"Cloud.ListAccounts", "GET", "/v1/accounts/", "", func(c *Client) error { return ignore(c.Cloud.ListAccounts(ctx, nil)) }},
		{"Cloud.InitiateScan", "POST", "/v2/scans/initiate/", "", func(c *Client) error { return ignore(c.Cloud.InitiateScan(ctx, "", nil)) }},
		{"Cloud.ListScans", "GET", "/v2/compliances/scan/", "", func(c *Client) error { return ignore(c.Cloud.ListScans(ctx, nil)) }},
		{"Cloud.GetScanResults", "GET", "/v2/compliances/scan/results/", "scan_id=9", func(c *Client) error {
			return ignore(c.Cloud.GetScanResults(ctx, "9", "", nil))
		}},
		{"Cloud.ListFindings", "GET", "/v2/compliances/findings/", "severity=high", func(c *Client) error {
			return ignore(c.Cloud.ListFindings(ctx, Filters{"severity": "high"}))
		}},
		{"Cloud.GetFinding", "GET", "/v2/compliances/findings/8/", "", func(c *Client) error { return ignore(c.Cloud.GetFinding(ctx, 8)) }},
		{"Cloud.Dashboard", "GET", "/v2/compliances/dashboard/cloud-stats/", "", func(c *Client) error { return ignore(c.Cloud.Dashboard(ctx, nil)) }},

		// RedTeam
		{"RedTeam.Methodologies", "GET", "/v2/threat-modeling/threat-engine/red-team/methodologies/", "", func(c *Client) error { return ignore(c.RedTeam.Methodologies(ctx)) }},
		{"RedTeam.Simulations", "GET", "/v2/threat-modeling/threat-engine/red-team/simulations/", "limit=5", func(c *Client) error {
			return ignore(c.RedTeam.Simulations(ctx, "", "", 5))
		}},
		{"RedTeam.Intelligence", "GET", "/v2/threat-modeling/threat-engine/threat-intelligence/", "", func(c *Client) error { return ignore(c.RedTeam.Intelligence(ctx)) }},
		{"RedTeam.GenerateAttackPaths", "POST", "/v2/threat-modeling/diagrams/d1/generate-attack-paths/", "", func(c *Client) error {
			return ignore(c.RedTeam.GenerateAttackPaths(ctx, "d1", "full", nil))
		}},
		{"RedTeam.AttackPaths", "GET", "/v2/threat-modeling/diagrams/d1/attack-paths/", "", func(c *Client) error { return ignore(c.RedTeam.AttackPaths(ctx, "d1")) }},
		{"RedTeam.GenerateSecurityRequirements", "POST", "/v2/threat-modeling/threat-engine/security-requirements/", "", func(c *Client) error {
			return ignore(c.RedTeam.GenerateSecurityRequirements(ctx, []map[string]any{{"id": "t1"}}, nil))
		}},

		// DigitalTwin
		{"DigitalTwin.Providers", "GET", "/v2/threat-modeling/digital-twin/providers/", "", func(c *Client) error { return ignore(c.DigitalTwin.Providers(ctx)) }},
		{"DigitalTwin.Resources", "GET", "/v2/threat-modeling/digital-twin/available-resources/", "provider=aws", func(c *Client) error {
			return ignore(c.DigitalTwin.Resources(ctx, "aws", "", 0))
		}},
		{"DigitalTwin.DiagramComponentStatus", "GET", "/v2/threat-modeling/digital-twin/diagram/d1/component-status/", "", func(c *Client) error {
			return ignore(c.DigitalTwin.DiagramComponentStatus(ctx, "d1"))
		}},
		{"DigitalTwin.MapComponent", "POST", "/v2/threat-modeling/digital-twin/diagram/d1/map-component/", "", func(c *Client) error {
			return ignore(c.DigitalTwin.MapComponent(ctx, "d1", "c1", "res1"))
		}},
		{"DigitalTwin.UnmapComponent", "DELETE", "/v2/threat-modeling/digital-twin/diagram/d1/component/c1/", "", func(c *Client) error {
			return c.DigitalTwin.UnmapComponent(ctx, "d1", "c1")
		}},
		{"DigitalTwin.SyncDiagramStatus", "POST", "/v2/threat-modeling/digital-twin/diagram/d1/sync/", "", func(c *Client) error {
			return ignore(c.DigitalTwin.SyncDiagramStatus(ctx, "d1"))
		}},
		{"DigitalTwin.ComponentStatus", "GET", "/v2/threat-modeling/digital-twin/component-status/c1/", "", func(c *Client) error {
			return ignore(c.DigitalTwin.ComponentStatus(ctx, "c1"))
		}},
		{"DigitalTwin.Health", "GET", "/v2/threat-modeling/digital-twin/health/", "", func(c *Client) error { return ignore(c.DigitalTwin.Health(ctx)) }},
		{"DigitalTwin.Analytics", "GET", "/v2/threat-modeling/digital-twin/analytics/", "", func(c *Client) error { return ignore(c.DigitalTwin.Analytics(ctx)) }},
		{"DigitalTwin.SyncResources", "POST", "/v2/threat-modeling/digital-twin/sync/", "", func(c *Client) error { return ignore(c.DigitalTwin.SyncResources(ctx, "pr1")) }},
		{"DigitalTwin.DiscoverResources", "POST", "/v2/threat-modeling/digital-twin/discover/", "", func(c *Client) error {
			return ignore(c.DigitalTwin.DiscoverResources(ctx, "pr1"))
		}},

		// Reports
		{"Reports.List", "GET", "/v2/threat-modeling/reports/", "", func(c *Client) error { return ignore(c.Reports.List(ctx, nil)) }},
		{"Reports.Create", "POST", "/v2/threat-modeling/reports/", "", func(c *Client) error { return ignore(c.Reports.Create(ctx, "d1", "", nil)) }},
		{"Reports.Get", "GET", "/v2/threat-modeling/reports/4/", "", func(c *Client) error { return ignore(c.Reports.Get(ctx, 4)) }},
		{"Reports.Export", "POST", "/v2/threat-modeling/reports/4/export/", "", func(c *Client) error { return ignore(c.Reports.Export(ctx, 4, "", nil)) }},
		{"Reports.Share", "POST", "/v2/threat-modeling/reports/4/share/", "", func(c *Client) error { return ignore(c.Reports.Share(ctx, 4, nil)) }},
		{"Reports.GetShared", "GET", "/v2/threat-modeling/reports/shared/tok/", "", func(c *Client) error { return ignore(c.Reports.GetShared(ctx, "tok")) }},
		{"Reports.Email", "POST", "/v2/threat-modeling/reports/4/email/", "", func(c *Client) error {
			return ignore(c.Reports.Email(ctx, 4, []string{"security@example.com"}, nil))
		}},
		{"Reports.Status", "GET", "/v2/threat-modeling/reports/4/status/", "", func(c *Client) error { return ignore(c.Reports.Status(ctx, 4)) }},
		{"Reports.Schedule", "POST", "/v2/threat-modeling/reports/schedule/", "", func(c *Client) error {
			return ignore(c.Reports.Schedule(ctx, "d1", map[string]any{"frequency": "weekly"}, nil))
		}},
		{"Reports.Analytics", "GET", "/v2/threat-modeling/reports/analytics/", "", func(c *Client) error { return ignore(c.Reports.Analytics(ctx)) }},
		{"Reports.ExportDiagram", "GET", "/v2/threat-modeling/diagrams/d1/export/csv/", "", func(c *Client) error {
			return ignore(c.Reports.ExportDiagram(ctx, "d1", "csv"))
		}},

		// SBOM
		{"SBOM.ListDocuments", "GET", "/v2/sbom/documents/", "page=1", func(c *Client) error { return ignore(c.SBOM.ListDocuments(ctx, 0, 0)) }},
		{"SBOM.GetDocument", "GET", "/v2/sbom/documents/doc1/", "", func(c *Client) error { return ignore(c.SBOM.GetDocument(ctx, "doc1")) }},
		{"SBOM.Generate", "POST", "/v2/sbom/generate/", "", func(c *Client) error {
			return ignore(c.SBOM.Generate(ctx, SBOMGenerateRequest{Files: []UploadFile{file("requirements.txt", "requests==2.32.3\n")}}))
		}},

		// Dashboard
		{"Dashboard.Overview", "GET", "/v2/dashboard/posture/", "", func(c *Client) error { return ignore(c.Dashboard.Overview(ctx)) }},
		{"Dashboard.RecentActivity", "GET", "/v1/tm/dashboard/recent-activity/", "limit=20", func(c *Client) error { return ignore(c.Dashboard.RecentActivity(ctx, 20)) }},
		{"Dashboard.RiskSummary", "GET", "/v1/tm/dashboard/risk-summary/", "", func(c *Client) error { return ignore(c.Dashboard.RiskSummary(ctx)) }},

		// Economics
		{"Economics.Dashboard", "GET", "/v2/threat-modeling/economics/dashboard/", "period=30d", func(c *Client) error { return ignore(c.Economics.Dashboard(ctx, "30d")) }},
		{"Economics.DiagramCostAnalysis", "GET", "/v2/threat-modeling/diagrams/d1/cost-analysis/", "", func(c *Client) error {
			return ignore(c.Economics.DiagramCostAnalysis(ctx, "d1"))
		}},
		{"Economics.ComponentTypeCost", "GET", "/v2/threat-modeling/component-types/6/cost-intelligence/", "", func(c *Client) error {
			return ignore(c.Economics.ComponentTypeCost(ctx, 6))
		}},
		{"Economics.Pricing", "GET", "/v2/threat-modeling/economic-intelligence/pricing/", "", func(c *Client) error { return ignore(c.Economics.Pricing(ctx, nil)) }},

		// MAESTRO
		{"MAESTRO.Process", "POST", "/v2/threat-modeling/diagrams/d1/process-maestro/", "", func(c *Client) error { return ignore(c.MAESTRO.Process(ctx, "d1", nil)) }},
		{"MAESTRO.CalculateRiskScores", "POST", "/v2/threat-modeling/diagrams/d1/risk-scores/", "", func(c *Client) error {
			return ignore(c.MAESTRO.CalculateRiskScores(ctx, "d1", nil))
		}},
		{"MAESTRO.GenerateSecurityRequirements", "POST", "/v2/threat-modeling/diagrams/d1/generate-security-requirements/", "", func(c *Client) error {
			return ignore(c.MAESTRO.GenerateSecurityRequirements(ctx, "d1", nil))
		}},
		{"MAESTRO.RefreshPriorities", "POST", "/v2/threat-modeling/diagrams/d1/refresh-priorities/", "", func(c *Client) error {
			return ignore(c.MAESTRO.RefreshPriorities(ctx, "d1", nil))
		}},
		{"MAESTRO.EstimateRefreshCost", "GET", "/v2/threat-modeling/diagrams/d1/refresh-priorities/estimate/", "", func(c *Client) error {
			return ignore(c.MAESTRO.EstimateRefreshCost(ctx, "d1"))
		}},

		// ML
		{"ML.Predict", "POST", "/v2/threat-modeling/diagrams/7/ml-predictions/", "", func(c *Client) error { return ignore(c.ML.Predict(ctx, 7, nil)) }},
		{"ML.AnalyzePatterns", "POST", "/v2/threat-modeling/ml/analyze-patterns/", "", func(c *Client) error { return ignore(c.ML.AnalyzePatterns(ctx, nil)) }},
		{"ML.ModelPerformance", "GET", "/v2/threat-modeling/ml/model-performance/", "", func(c *Client) error { return ignore(c.ML.ModelPerformance(ctx)) }},
		{"ML.TrainModels", "POST", "/v2/threat-modeling/ml/train-models/", "", func(c *Client) error { return ignore(c.ML.TrainModels(ctx, nil)) }},
		{"ML.EnsemblePredict", "POST", "/v2/threat-modeling/ml/ensemble-predict/", "", func(c *Client) error { return ignore(c.ML.EnsemblePredict(ctx, nil)) }},

		// MultiAgent
		{"MultiAgent.ExecuteWorkflow", "POST", "/v2/threat-modeling/v2/multi-agent/workflow/", "", func(c *Client) error {
			return ignore(c.MultiAgent.ExecuteWorkflow(ctx, "threat_analysis", nil, nil))
		}},
		{"MultiAgent.AIAssistant", "POST", "/v2/threat-modeling/ai/assistant/", "", func(c *Client) error {
			return ignore(c.MultiAgent.AIAssistant(ctx, "hello", nil, nil))
		}},
		{"MultiAgent.GenerateArchitecture", "POST", "/v2/threat-modeling/ai/generate-architecture/", "", func(c *Client) error {
			return ignore(c.MultiAgent.GenerateArchitecture(ctx, "a web shop", nil))
		}},
		{"MultiAgent.AnalyzeSecurity", "POST", "/v2/threat-modeling/ai/analyze-security/", "", func(c *Client) error {
			return ignore(c.MultiAgent.AnalyzeSecurity(ctx, "d1", nil))
		}},
		{"MultiAgent.VoiceToArchitecture", "POST", "/v2/threat-modeling/ai/voice-to-architecture/", "", func(c *Client) error {
			return ignore(c.MultiAgent.VoiceToArchitecture(ctx, "a queue and a worker", nil, nil))
		}},
		{"MultiAgent.Analyze", "POST", "/v2/threat-modeling/ai-agents/analyze/", "", func(c *Client) error {
			return ignore(c.MultiAgent.Analyze(ctx, map[string]any{"content": "x"}))
		}},

		// Marketplace
		{"Marketplace.Templates", "GET", "/v2/marketplace/templates/", "category=web&page=1", func(c *Client) error {
			return ignore(c.Marketplace.Templates(ctx, "web", "", 0, 0))
		}},
		{"Marketplace.Categories", "GET", "/v2/marketplace/categories/", "", func(c *Client) error { return ignore(c.Marketplace.Categories(ctx)) }},
		{"Marketplace.Featured", "GET", "/v2/marketplace/featured/", "", func(c *Client) error { return ignore(c.Marketplace.Featured(ctx)) }},
	}
}

// TestEveryResourceCallRoute asserts the HTTP method and path of every resource call.
func TestEveryResourceCallRoute(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL, WithAgentKey("agk_test_1"))
	seen := map[string]bool{}
	for _, tc := range routeCases() {
		t.Run(tc.name, func(t *testing.T) {
			if seen[tc.name] {
				t.Fatalf("duplicate case %s", tc.name)
			}
			seen[tc.name] = true
			before := f.count()
			if err := tc.call(c); err != nil {
				t.Fatalf("call failed: %v", err)
			}
			if f.count() != before+1 {
				t.Fatalf("requests sent = %d, want 1", f.count()-before)
			}
			r := f.last(t)
			if r.method != tc.method {
				t.Errorf("method = %s, want %s", r.method, tc.method)
			}
			if r.path != "/aribot-api"+tc.path {
				t.Errorf("path = %s, want /aribot-api%s", r.path, tc.path)
			}
			if tc.query != "" && r.query != tc.query {
				t.Errorf("query = %q, want %q", r.query, tc.query)
			}
			if len(r.body) > 0 && r.contentType == "" {
				t.Error("a body without a Content-Type")
			}
			if r.method == "GET" && len(r.body) > 0 {
				t.Error("a GET with a body")
			}
		})
	}
}

// TestRouteTableCoversEveryMethod fails when a service method has no case in routeCases.
func TestRouteTableCoversEveryMethod(t *testing.T) {
	clearEnv(t)
	c, err := New(WithAPIKey(testKey))
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, tc := range routeCases() {
		covered[tc.name] = true
	}
	v := reflect.ValueOf(c).Elem()
	services := 0
	for i := 0; i < v.NumField(); i++ {
		field := v.Type().Field(i)
		if !field.IsExported() || field.Type.Kind() != reflect.Pointer {
			continue
		}
		if !strings.HasSuffix(field.Type.Elem().Name(), "Service") {
			continue
		}
		services++
		for m := 0; m < field.Type.NumMethod(); m++ {
			name := field.Name + "." + field.Type.Method(m).Name
			if !covered[name] {
				t.Errorf("no route case for %s", name)
			}
		}
	}
	if services != 20 {
		t.Errorf("services = %d, want 20", services)
	}
}

func decodeBody(t *testing.T, r recorded) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("body %q is not a JSON object: %v", r.body, err)
	}
	return m
}

func TestGatesDecideBodyAndDecision(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusOK, `{"outcome":"block","rule_set_sha":"abc","reasons":["r1"],"unmapped_files":[],"findings":[{"rule":"R1","fix_ref":"F-1"}],"gate_run_id":77,"gate":"pull_request","head_sha":"ab12","halt_checked":true}`)
	})
	c, _ := newTestClient(t, f.URL)
	d, err := c.Gates.Decide(context.Background(), GateDecideRequest{
		GateConfigID: 12,
		Gate:         "pull_request",
		HeadSHA:      "ab12",
		Files:        []ChangedFile{{Path: "api/pay.go", ChangedLines: [][2]int{{40, 72}}}, {Path: "README.md"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := decodeBody(t, f.last(t))
	if body["gate_config_id"] != float64(12) || body["gate"] != "pull_request" || body["head_sha"] != "ab12" || body["dirty"] != false {
		t.Errorf("body = %v", body)
	}
	files, _ := body["files"].([]any)
	if len(files) != 2 {
		t.Fatalf("files = %v", body["files"])
	}
	second, _ := files[1].(map[string]any)
	if lines, ok := second["changed_lines"].([]any); !ok || len(lines) != 0 {
		t.Errorf("changed_lines must be [] when not given, got %v", second["changed_lines"])
	}
	if len(body) != 5 {
		t.Errorf("only paths and line ranges may be sent; body has %d fields: %v", len(body), body)
	}
	if d.Outcome != "block" || d.Passed() || d.GateRunID == nil || *d.GateRunID != 77 || d.RuleSetSHA == nil || len(d.Findings) != 1 {
		t.Errorf("decision = %+v", d)
	}
	if !strings.Contains(string(d.Raw), `"halt_checked":true`) {
		t.Errorf("Raw = %s", d.Raw)
	}
	for outcome, want := range map[string]bool{"allow": true, "warn": true, "block": false, "": false, "unknown": false} {
		if got := (&GateDecision{Outcome: outcome}).Passed(); got != want {
			t.Errorf("Passed(%q) = %v", outcome, got)
		}
	}
	if (*GateDecision)(nil).Passed() {
		t.Error("a nil decision must not pass")
	}
	if _, err := c.Gates.Decide(context.Background(), GateDecideRequest{GateConfigID: 1}); !errors.Is(err, ErrConfig) {
		t.Errorf("missing gate: err = %v", err)
	}
}

func TestConnectorScanNeedsExactlyOneTarget(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	for _, req := range []ConnectorScanRequest{{}, {AccountID: 1, DiagramID: "d1"}} {
		if _, err := c.Connector.CreateScan(context.Background(), req); !errors.Is(err, ErrConfig) {
			t.Errorf("%+v: err = %v, want ErrConfig", req, err)
		}
	}
	if f.count() != 0 {
		t.Fatal("an invalid scan request was sent")
	}
}

func TestEmptyOptionsSendEmptyObject(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	if _, err := c.CodeReview.GenerateThreatFix(context.Background(), "s1", "t1", nil); err != nil {
		t.Fatal(err)
	}
	if got := string(f.last(t).body); got != "{}" {
		t.Fatalf("body = %q, want {}", got)
	}
	if _, err := c.CodeReview.StartScan(context.Background(), "s1"); err != nil {
		t.Fatal(err)
	}
	if got := f.last(t).body; len(got) != 0 {
		t.Fatalf("StartScan body = %q, want none", got)
	}
}

func TestMultipartUpload(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	_, err := c.CodeReview.UploadFiles(context.Background(), "s1", []UploadFile{
		{Name: "src/main.go", Content: strings.NewReader("package main")},
		{Name: `C:\work\util.go`, Content: strings.NewReader("package util")},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	mediaType, ps, err := mime.ParseMediaType(r.contentType)
	if err != nil || mediaType != "multipart/form-data" {
		t.Fatalf("Content-Type = %q", r.contentType)
	}
	mr := multipart.NewReader(bytes.NewReader(r.body), ps["boundary"])
	var names, contents []string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if part.FormName() != "files" {
			t.Errorf("form field = %q, want files", part.FormName())
		}
		b, _ := io.ReadAll(part)
		names = append(names, part.FileName())
		contents = append(contents, string(b))
	}
	if strings.Join(names, ",") != "main.go,util.go" || strings.Join(contents, ",") != "package main,package util" {
		t.Fatalf("parts = %v %v", names, contents)
	}
	if _, err := c.CodeReview.UploadFiles(context.Background(), "s1", nil); !errors.Is(err, ErrConfig) {
		t.Errorf("no files: err = %v", err)
	}
	if _, err := c.CodeReview.UploadFiles(context.Background(), "s1", []UploadFile{{Name: "x"}}); !errors.Is(err, ErrConfig) {
		t.Errorf("nil content: err = %v", err)
	}
}

func TestSBOMGenerateJSONWithoutFiles(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	no := false
	if _, err := c.SBOM.Generate(context.Background(), SBOMGenerateRequest{RepositoryURL: "https://github.com/example/app", IncludeVulnerabilities: &no}); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.contentType != "application/json" {
		t.Fatalf("Content-Type = %q", r.contentType)
	}
	body := decodeBody(t, r)
	if body["repository_url"] != "https://github.com/example/app" || body["includeVulnerabilities"] != false {
		t.Errorf("body = %v", body)
	}
	if _, err := c.SBOM.Generate(context.Background(), SBOMGenerateRequest{}); !errors.Is(err, ErrConfig) {
		t.Errorf("empty request: err = %v", err)
	}
}

func TestArgumentChecks(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	ctx := context.Background()
	if _, err := c.Compliance.Dashboard(ctx, "nope", nil); !errors.Is(err, ErrConfig) {
		t.Errorf("Compliance.Dashboard view: err = %v", err)
	}
	if _, err := c.Reports.ExportDiagram(ctx, "d1", "docx"); !errors.Is(err, ErrConfig) {
		t.Errorf("ExportDiagram format: err = %v", err)
	}
	if f.count() != 0 {
		t.Fatal("an invalid request was sent")
	}
}

func TestListResultsAreRawJSON(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			writeJSON(w, http.StatusOK, `[{"id":1},{"id":2}]`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html></html>"))
	})
	c, _ := newTestClient(t, f.URL)
	raw, err := c.ThreatModeling.List(context.Background(), DiagramListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil || len(items) != 2 {
		t.Fatalf("raw = %s, err = %v", raw, err)
	}
	if _, err := c.ThreatModeling.List(context.Background(), DiagramListOptions{}); err == nil {
		t.Fatal("an HTML body must not be returned as JSON")
	}
}
