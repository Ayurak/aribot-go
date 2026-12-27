package aribot

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// Version is the SDK version, sent in the User-Agent header.
const Version = "1.0.0"

const (
	// DefaultBaseURL is the Aribot server the client talks to unless WithBaseURL is given.
	DefaultBaseURL = "https://aribot.ayurak.com"
	// DefaultTimeout is the time limit for one HTTP attempt unless WithTimeout is given.
	DefaultTimeout = 60 * time.Second

	apiPrefix = "/aribot-api"
	userAgent = "aribot-sdk-go/" + Version
)

const (
	kindAPIKey   = "api_key"
	kindJWT      = "jwt"
	kindAgentKey = "agent_key"
)

// credential is a secret and where it came from. Its value is never printed.
type credential struct {
	kind   string
	value  string
	source string
}

func (c *credential) describe() string {
	if c == nil {
		return "none"
	}
	return c.kind + " from " + c.source
}

// String, GoString and Format keep the value out of every fmt verb.
func (c *credential) String() string { return "credential(" + c.describe() + ")" }

func (c *credential) GoString() string { return c.String() }

func (c *credential) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// kindOf follows the server's rule: a JWT has exactly two dots; Aribot API keys have none.
func kindOf(value string) string {
	if strings.Count(value, ".") == 2 {
		return kindJWT
	}
	return kindAPIKey
}

// cleanSecret trims the value and refuses whitespace or control characters inside it.
func cleanSecret(value, what string) (string, error) {
	v := strings.TrimSpace(value)
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return "", configErr(what + " contains whitespace or a control character")
		}
	}
	return v, nil
}

// settings collects what the options set.
type settings struct {
	baseURL  string
	apiKey   string
	agentKey string
	timeout  time.Duration
}

// Option configures a Client. Printing an Option never shows a credential.
type Option struct {
	desc  string
	apply func(*settings) error
}

// String describes the option without its secret.
func (o Option) String() string {
	if o.desc == "" {
		return "aribot.Option"
	}
	return o.desc
}

// GoString describes the option without its secret.
func (o Option) GoString() string { return o.String() }

// Format writes String for every verb, so no fmt verb can print a secret.
func (o Option) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

// WithAPIKey sets the credential: an Aribot API key (sent as X-API-Key) or a JWT access token
// (sent as Authorization: Bearer). A value with exactly two dots is treated as a JWT.
// Without this option the client reads ARIBOT_API_KEY, then ARIBOT_TOKEN.
func WithAPIKey(key string) Option {
	return Option{desc: "aribot.WithAPIKey([redacted])", apply: func(s *settings) error {
		v, err := cleanSecret(key, "the API key")
		if err != nil {
			return err
		}
		s.apiKey = v
		return nil
	}}
}

// WithAgentKey sets the agent key (agk_...) used only by Gateway.Decide, the agent decision
// API. Without this option the client reads ARIBOT_AGENT_KEY.
func WithAgentKey(key string) Option {
	return Option{desc: "aribot.WithAgentKey([redacted])", apply: func(s *settings) error {
		v, err := cleanSecret(key, "the agent key")
		if err != nil {
			return err
		}
		s.agentKey = v
		return nil
	}}
}

// WithBaseURL sets the server, host only, for example https://aribot.ayurak.com.
// It must use https; plain http is accepted for localhost, 127.0.0.1 and ::1 only.
// A URL with credentials, a path, a query or a fragment is refused.
func WithBaseURL(baseURL string) Option {
	return Option{desc: fmt.Sprintf("aribot.WithBaseURL(%q)", safeURLText(baseURL)), apply: func(s *settings) error {
		s.baseURL = baseURL
		return nil
	}}
}

// WithTimeout sets the time limit for one HTTP attempt. The default is DefaultTimeout.
// For a limit on the whole call, retries included, use a context deadline.
func WithTimeout(d time.Duration) Option {
	return Option{desc: fmt.Sprintf("aribot.WithTimeout(%s)", d), apply: func(s *settings) error {
		if d <= 0 {
			return configErr("the timeout must be positive")
		}
		s.timeout = d
		return nil
	}}
}

// safeURLText drops any userinfo from a URL before it is shown.
func safeURLText(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "(invalid URL)"
	}
	return u.Redacted()
}

// normalizeBaseURL validates the base URL and returns scheme://host[:port].
func normalizeBaseURL(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	u, err := url.Parse(text)
	if err != nil || u.Opaque != "" {
		return "", configErr("the base URL must look like https://host")
	}
	host := strings.ToLower(u.Hostname())
	if (u.Scheme != "https" && u.Scheme != "http") || host == "" {
		return "", configErr("the base URL must look like https://host")
	}
	if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", configErr("the base URL must use https (plain http is allowed for localhost, 127.0.0.1 and ::1 only)")
	}
	if u.User != nil {
		return "", configErr("the base URL must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(text, "?#") {
		return "", configErr("the base URL must not contain a query or a fragment")
	}
	if u.Path != "" && u.Path != "/" {
		return "", configErr("the base URL must be the host only, for example https://aribot.ayurak.com")
	}
	return u.Scheme + "://" + u.Host, nil
}

// Client is the Aribot API client. Create it with New. A Client is safe for concurrent use.
//
// Printing a Client with any fmt verb shows the base URL and the credential's kind and
// source only.
type Client struct {
	baseURL string
	cred    *credential
	agent   *credential
	hc      *http.Client
	sleep   func(context.Context, time.Duration) error

	// Stable surfaces.

	// Gates: the server's pass or block decision for a code change.
	Gates *GatesService
	// Gateway: the agent decision API, authenticated with the agent key.
	Gateway *GatewayService
	// Connector: the API the hosted Aribot connector uses.
	Connector *ConnectorService
	// CodeReview: review code against the threat model.
	CodeReview *CodeReviewService
	// Pipeline: CI/CD projects, scans, findings and security gates.
	Pipeline *PipelineService
	// Developer: API keys and usage.
	Developer *DeveloperService

	// Platform areas.

	ThreatModeling *ThreatModelingService
	Compliance     *ComplianceService
	Remediation    *RemediationService
	Cloud          *CloudService
	RedTeam        *RedTeamService
	DigitalTwin    *DigitalTwinService
	Reports        *ReportsService
	SBOM           *SBOMService
	Dashboard      *DashboardService
	Economics      *EconomicsService
	MAESTRO        *MAESTROService
	ML             *MLService
	MultiAgent     *MultiAgentService
	Marketplace    *MarketplaceService
}

// New creates a client.
//
// The credential is taken from WithAPIKey, then the ARIBOT_API_KEY environment variable,
// then ARIBOT_TOKEN. A client without one can still be created; its calls (other than
// Gateway.Decide) then fail with an error that matches ErrConfig.
//
// TLS certificates are always verified. To trust a private CA as well as the system
// roots, set ARIBOT_CA_BUNDLE to a PEM file.
func New(opts ...Option) (*Client, error) {
	s := settings{baseURL: DefaultBaseURL, timeout: DefaultTimeout}
	for _, o := range opts {
		if o.apply == nil {
			continue
		}
		if err := o.apply(&s); err != nil {
			return nil, err
		}
	}
	base, err := normalizeBaseURL(s.baseURL)
	if err != nil {
		return nil, err
	}
	cred, err := resolveCredential(s.apiKey)
	if err != nil {
		return nil, err
	}
	agent, err := resolveAgentKey(s.agentKey)
	if err != nil {
		return nil, err
	}
	hc, err := newHTTPClient(s.timeout)
	if err != nil {
		return nil, err
	}
	c := &Client{baseURL: base, cred: cred, agent: agent, hc: hc, sleep: sleepContext}
	c.Gates = &GatesService{c: c}
	c.Gateway = &GatewayService{c: c}
	c.Connector = &ConnectorService{c: c}
	c.CodeReview = &CodeReviewService{c: c}
	c.Pipeline = &PipelineService{c: c}
	c.Developer = &DeveloperService{c: c}
	c.ThreatModeling = &ThreatModelingService{c: c}
	c.Compliance = &ComplianceService{c: c}
	c.Remediation = &RemediationService{c: c}
	c.Cloud = &CloudService{c: c}
	c.RedTeam = &RedTeamService{c: c}
	c.DigitalTwin = &DigitalTwinService{c: c}
	c.Reports = &ReportsService{c: c}
	c.SBOM = &SBOMService{c: c}
	c.Dashboard = &DashboardService{c: c}
	c.Economics = &EconomicsService{c: c}
	c.MAESTRO = &MAESTROService{c: c}
	c.ML = &MLService{c: c}
	c.MultiAgent = &MultiAgentService{c: c}
	c.Marketplace = &MarketplaceService{c: c}
	return c, nil
}

func resolveCredential(fromOption string) (*credential, error) {
	if fromOption != "" {
		return &credential{kind: kindOf(fromOption), value: fromOption, source: "option"}, nil
	}
	for _, name := range []string{"ARIBOT_API_KEY", "ARIBOT_TOKEN"} {
		v, err := cleanSecret(os.Getenv(name), name)
		if err != nil {
			return nil, err
		}
		if v != "" {
			return &credential{kind: kindOf(v), value: v, source: "env:" + name}, nil
		}
	}
	return nil, nil
}

func resolveAgentKey(fromOption string) (*credential, error) {
	if fromOption != "" {
		return &credential{kind: kindAgentKey, value: fromOption, source: "option"}, nil
	}
	v, err := cleanSecret(os.Getenv("ARIBOT_AGENT_KEY"), "ARIBOT_AGENT_KEY")
	if err != nil {
		return nil, err
	}
	if v == "" {
		return nil, nil
	}
	return &credential{kind: kindAgentKey, value: v, source: "env:ARIBOT_AGENT_KEY"}, nil
}

// BaseURL returns the server the client talks to, for example https://aribot.ayurak.com.
func (c *Client) BaseURL() string { return c.baseURL }

// CredentialKind returns "api_key", "jwt", or "" when the client has no credential.
func (c *Client) CredentialKind() string {
	if c.cred == nil {
		return ""
	}
	return c.cred.kind
}

// CredentialSource returns where the credential came from: "option", "env:ARIBOT_API_KEY",
// "env:ARIBOT_TOKEN", or "" when there is none. The value itself is never exposed.
func (c *Client) CredentialSource() string {
	if c.cred == nil {
		return ""
	}
	return c.cred.source
}

// HasAgentKey reports whether an agent key was configured for Gateway.Decide.
func (c *Client) HasAgentKey() bool { return c.agent != nil }

// String describes the client without its credential.
func (c *Client) String() string {
	if c == nil {
		return "aribot.Client(nil)"
	}
	agent := "unset"
	if c.agent != nil {
		agent = "set"
	}
	return fmt.Sprintf("aribot.Client{baseURL: %q, credential: %s, agentKey: %s}", c.baseURL, c.cred.describe(), agent)
}

// GoString describes the client without its credential.
func (c *Client) GoString() string { return c.String() }

// Format writes String for every verb, so no fmt verb can print the credential.
func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// Health calls GET /aribot-api/health/.
func (c *Client) Health(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return c.object(ctx, http.MethodGet, route("/health/"), nil, nil, opts)
}

// Me calls GET /aribot-api/v1/users/me/: the signed-in user, or the API key's owner.
func (c *Client) Me(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return c.object(ctx, http.MethodGet, route("/v1/users/me/"), nil, nil, opts)
}

// Usage calls GET /aribot-api/v1/developer/rate-limits/usage/: requests this minute, hour
// and day.
func (c *Client) Usage(ctx context.Context, opts ...CallOption) (map[string]any, error) {
	return c.object(ctx, http.MethodGet, route("/v1/developer/rate-limits/usage/"), nil, nil, opts)
}
