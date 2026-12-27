package aribot

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBaseURLRules(t *testing.T) {
	cases := []struct {
		in   string
		want string // "" means refused
	}{
		{"https://aribot.ayurak.com", "https://aribot.ayurak.com"},
		{"https://aribot.ayurak.com/", "https://aribot.ayurak.com"},
		{"  https://aribot.example:8443  ", "https://aribot.example:8443"},
		{"http://localhost:8000", "http://localhost:8000"},
		{"http://127.0.0.1:8000", "http://127.0.0.1:8000"},
		{"http://[::1]:8000", "http://[::1]:8000"},
		{"http://aribot.ayurak.com", ""},
		{"http://10.0.0.5", ""},
		{"ftp://aribot.ayurak.com", ""},
		{"aribot.ayurak.com", ""},
		{"https://", ""},
		{"https://user:pass@aribot.ayurak.com", ""},
		{"https://token@aribot.ayurak.com", ""},
		{"https://aribot.ayurak.com?x=1", ""},
		{"https://aribot.ayurak.com/?", ""},
		{"https://aribot.ayurak.com#frag", ""},
		{"https://aribot.ayurak.com/aribot-api", ""},
		{"https://aribot.ayurak.com/other/", ""},
	}
	for _, tc := range cases {
		got, err := normalizeBaseURL(tc.in)
		if tc.want == "" {
			if err == nil || !errors.Is(err, ErrConfig) {
				t.Errorf("normalizeBaseURL(%q) = %q, %v; want an ErrConfig error", tc.in, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("normalizeBaseURL(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestNewRefusesPlainHTTPForRemoteHost(t *testing.T) {
	clearEnv(t)
	_, err := New(WithBaseURL("http://aribot.ayurak.com"), WithAPIKey(testKey))
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("New with http base URL: err = %v, want ErrConfig", err)
	}
	if err != nil && strings.Contains(err.Error(), testKey) {
		t.Fatal("the error shows the key")
	}
}

func TestDefaultBaseURL(t *testing.T) {
	clearEnv(t)
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL() != DefaultBaseURL {
		t.Fatalf("BaseURL = %q, want %q", c.BaseURL(), DefaultBaseURL)
	}
}

func TestHeadersForAPIKey(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	if _, err := c.Me(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if got := r.header.Get("X-API-Key"); got != testKey {
		t.Errorf("X-API-Key = %q", got)
	}
	if got := r.header.Get("Authorization"); got != "" {
		t.Errorf("Authorization must be empty for an API key, got %q", got)
	}
	if got := r.header.Get("User-Agent"); got != "aribot-sdk-go/1.0.0" {
		t.Errorf("User-Agent = %q", got)
	}
	if got := r.header.Get("Accept"); got != "application/json" {
		t.Errorf("Accept = %q", got)
	}
	if r.path != "/aribot-api/v1/users/me/" {
		t.Errorf("path = %q", r.path)
	}
}

func TestHeadersForJWT(t *testing.T) {
	f := newFake(t, nil)
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
	c, _ := newTestClient(t, f.URL, WithAPIKey(jwt))
	if c.CredentialKind() != "jwt" {
		t.Fatalf("CredentialKind = %q, want jwt", c.CredentialKind())
	}
	if _, err := c.Me(context.Background()); err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if got := r.header.Get("Authorization"); got != "Bearer "+jwt {
		t.Errorf("Authorization = %q", got)
	}
	if got := r.header.Get("X-API-Key"); got != "" {
		t.Errorf("X-API-Key must be empty for a JWT, got %q", got)
	}
}

func TestKindOf(t *testing.T) {
	cases := map[string]string{
		"a.b.c":        kindJWT,
		"abc":          kindAPIKey,
		"a.b":          kindAPIKey,
		"a.b.c.d":      kindAPIKey,
		"ak_live_1234": kindAPIKey,
	}
	for in, want := range cases {
		if got := kindOf(in); got != want {
			t.Errorf("kindOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCredentialOrder(t *testing.T) {
	f := newFake(t, nil)

	clearEnv(t)
	t.Setenv("ARIBOT_API_KEY", "env_api_key")
	t.Setenv("ARIBOT_TOKEN", "env.token.value")
	c, err := New(WithBaseURL(f.URL), WithAPIKey("option_key"))
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialSource() != "option" {
		t.Errorf("source = %q, want option", c.CredentialSource())
	}
	if _, err := c.Me(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.last(t).header.Get("X-API-Key"); got != "option_key" {
		t.Errorf("option must win: X-API-Key = %q", got)
	}

	c, err = New(WithBaseURL(f.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialSource() != "env:ARIBOT_API_KEY" {
		t.Errorf("source = %q, want env:ARIBOT_API_KEY", c.CredentialSource())
	}

	t.Setenv("ARIBOT_API_KEY", "")
	c, err = New(WithBaseURL(f.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialSource() != "env:ARIBOT_TOKEN" || c.CredentialKind() != "jwt" {
		t.Errorf("source, kind = %q, %q; want env:ARIBOT_TOKEN, jwt", c.CredentialSource(), c.CredentialKind())
	}
	if _, err := c.Me(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.last(t).header.Get("Authorization"); got != "Bearer env.token.value" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestNoCredential(t *testing.T) {
	f := newFake(t, nil)
	clearEnv(t)
	c, err := New(WithBaseURL(f.URL))
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialKind() != "" || c.CredentialSource() != "" {
		t.Fatal("a client without a credential must report none")
	}
	_, err = c.Me(context.Background())
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
	if f.count() != 0 {
		t.Fatal("a request was sent without a credential")
	}
}

func TestCredentialWithWhitespaceRefused(t *testing.T) {
	clearEnv(t)
	if _, err := New(WithAPIKey("abc def")); !errors.Is(err, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
	t.Setenv("ARIBOT_API_KEY", "abc\ndef")
	if _, err := New(); !errors.Is(err, ErrConfig) {
		t.Fatalf("err = %v, want ErrConfig", err)
	}
}

func TestRedirectIsNeverFollowed(t *testing.T) {
	other := newFake(t, nil)
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	})
	c, sleeps := newTestClient(t, f.URL)
	_, err := c.Me(context.Background())
	if !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("err = %v, want ErrRedirectRefused", err)
	}
	if other.count() != 0 {
		t.Fatal("the redirect was followed")
	}
	if f.count() != 1 || len(sleeps.all()) != 0 {
		t.Fatalf("a redirect must not be retried: %d requests, %d sleeps", f.count(), len(sleeps.all()))
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("the error shows the key")
	}
}

func TestRedirectWithoutLocationIsRefused(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		w.WriteHeader(http.StatusMultipleChoices)
	})
	c, _ := newTestClient(t, f.URL)
	if _, err := c.Me(context.Background()); !errors.Is(err, ErrRedirectRefused) {
		t.Fatalf("err = %v, want ErrRedirectRefused", err)
	}
}

func TestGETRetriedOnRetryableStatus(t *testing.T) {
	for _, status := range []int{429, 502, 503, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
				if n < 3 {
					writeJSON(w, status, `{"detail":"busy"}`)
					return
				}
				writeJSON(w, http.StatusOK, `{"ok":true}`)
			})
			c, sleeps := newTestClient(t, f.URL)
			got, err := c.Me(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got["ok"] != true {
				t.Fatalf("body = %v", got)
			}
			if f.count() != 3 {
				t.Fatalf("requests = %d, want 3", f.count())
			}
			want := []time.Duration{time.Second, 2 * time.Second}
			if d := sleeps.all(); len(d) != 2 || d[0] != want[0] || d[1] != want[1] {
				t.Fatalf("sleeps = %v, want %v", d, want)
			}
		})
	}
}

func TestGETGivesUpAfterThreeAttempts(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusBadGateway, `{"detail":"down"}`)
	})
	c, _ := newTestClient(t, f.URL)
	_, err := c.Me(context.Background())
	if !errors.Is(err, ErrServer) {
		t.Fatalf("err = %v, want ErrServer", err)
	}
	if f.count() != 3 {
		t.Fatalf("requests = %d, want 3", f.count())
	}
}

func TestStatus500IsNotRetried(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusInternalServerError, `{}`)
	})
	c, _ := newTestClient(t, f.URL)
	if _, err := c.Me(context.Background()); !errors.Is(err, ErrServer) {
		t.Fatalf("err = %v, want ErrServer", err)
	}
	if f.count() != 1 {
		t.Fatalf("requests = %d, want 1", f.count())
	}
}

func TestRetryAfterHonouredAndCapped(t *testing.T) {
	cases := []struct {
		header string
		want   time.Duration
	}{
		{"2", 2 * time.Second},
		{"0.5", 500 * time.Millisecond},
		{"120", 30 * time.Second},
		{"86400", 30 * time.Second},
		{"soon", time.Second}, // unparseable: the normal backoff
	}
	for _, tc := range cases {
		t.Run(tc.header, func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
				if n == 1 {
					w.Header().Set("Retry-After", tc.header)
					writeJSON(w, http.StatusTooManyRequests, `{}`)
					return
				}
				writeJSON(w, http.StatusOK, `{}`)
			})
			c, sleeps := newTestClient(t, f.URL)
			if _, err := c.Me(context.Background()); err != nil {
				t.Fatal(err)
			}
			if d := sleeps.all(); len(d) != 1 || d[0] != tc.want {
				t.Fatalf("sleeps = %v, want [%v]", d, tc.want)
			}
		})
	}
}

func TestRetryAfterHTTPDate(t *testing.T) {
	d := retryDelay(http.Header{"Retry-After": {time.Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)}}, 1)
	if d != maxRetryAfter {
		t.Fatalf("delay = %v, want the 30 s cap", d)
	}
}

func TestPOSTIsNotRetried(t *testing.T) {
	for _, status := range []int{429, 502, 503, 504} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
				w.Header().Set("Retry-After", "1")
				writeJSON(w, status, `{}`)
			})
			c, sleeps := newTestClient(t, f.URL)
			_, err := c.Pipeline.Scan(context.Background(), "p1", PipelineScanRequest{Branch: "main"})
			if err == nil {
				t.Fatal("want an error")
			}
			if f.count() != 1 || len(sleeps.all()) != 0 {
				t.Fatalf("a POST was retried: %d requests, %d sleeps", f.count(), len(sleeps.all()))
			}
			if f.last(t).header.Get("Idempotency-Key") != "" {
				t.Fatal("Idempotency-Key sent without the option")
			}
		})
	}
}

func TestPOSTNotRetriedOnNetworkError(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	c, sleeps := newTestClient(t, deadURL)
	_, err := c.Pipeline.Scan(context.Background(), "p1", PipelineScanRequest{})
	var ne *NetworkError
	if !errors.As(err, &ne) {
		t.Fatalf("err = %v, want *NetworkError", err)
	}
	if len(sleeps.all()) != 0 {
		t.Fatalf("a POST was retried after a network error: %v", sleeps.all())
	}
}

func TestGETRetriedOnNetworkError(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	c, sleeps := newTestClient(t, deadURL)
	_, err := c.Me(context.Background())
	var ne *NetworkError
	if !errors.As(err, &ne) {
		t.Fatalf("err = %v, want *NetworkError", err)
	}
	if got := len(sleeps.all()); got != 2 {
		t.Fatalf("sleeps = %d, want 2 (3 attempts)", got)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("the error shows the key")
	}
}

func TestIdempotencyKeyMakesWriteRetryable(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		if n == 1 {
			writeJSON(w, http.StatusServiceUnavailable, `{}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"job_id":"j1"}`)
	})
	c, _ := newTestClient(t, f.URL)
	got, err := c.Connector.CreateScan(context.Background(), ConnectorScanRequest{DiagramID: "42"}, WithIdempotencyKey("scan-42-a"))
	if err != nil {
		t.Fatal(err)
	}
	if got["job_id"] != "j1" || f.count() != 2 {
		t.Fatalf("body %v after %d requests; want j1 after 2", got, f.count())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, r := range f.reqs {
		if r.header.Get("Idempotency-Key") != "scan-42-a" {
			t.Errorf("request %d: Idempotency-Key = %q", i+1, r.header.Get("Idempotency-Key"))
		}
		if string(r.body) != `{"diagram_id":"42"}` {
			t.Errorf("request %d: body = %s", i+1, r.body)
		}
	}
}

func TestInvalidIdempotencyKeyRefused(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	for _, key := range []string{"", "has space", "line\nbreak", strings.Repeat("k", 256), "café"} {
		_, err := c.Connector.CreateScan(context.Background(), ConnectorScanRequest{DiagramID: "42"}, WithIdempotencyKey(key))
		if !errors.Is(err, ErrConfig) {
			t.Errorf("key %q: err = %v, want ErrConfig", key, err)
		}
	}
	if f.count() != 0 {
		t.Fatal("a request was sent with an invalid idempotency key")
	}
}

func TestContextCancelled(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Me(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	var nilCtx context.Context
	if _, err := c.do(nilCtx, &request{method: http.MethodGet, path: "/health/"}, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil context: err = %v, want ErrConfig", err)
	}
}

func TestPathSegmentsEscaped(t *testing.T) {
	f := newFake(t, nil)
	c, _ := newTestClient(t, f.URL)
	if _, err := c.ThreatModeling.Get(context.Background(), "a/b?c"); err != nil {
		t.Fatal(err)
	}
	if got := f.last(t).path; got != "/aribot-api/v1/tm/diagrams/a%2Fb%3Fc/" {
		t.Fatalf("path = %q", got)
	}
	for _, id := range []string{"", ".", ".."} {
		if _, err := c.ThreatModeling.Get(context.Background(), id); !errors.Is(err, ErrConfig) {
			t.Errorf("id %q: err = %v, want ErrConfig", id, err)
		}
	}
	if f.count() != 1 {
		t.Fatalf("requests = %d, want 1", f.count())
	}
}

func TestCredentialNeverPrinted(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		// A server that echoes the key back must not get it into the error.
		writeJSON(w, http.StatusUnauthorized, `{"detail":"bad key `+r.Header.Get("X-API-Key")+`","code":"bad_key"}`)
	})
	agentKey := "agk_test_AGENTSECRET9876"
	keyOpt := WithAPIKey(testKey)
	agentOpt := WithAgentKey(agentKey)
	c, _ := newTestClient(t, f.URL, agentOpt)

	var shown []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%T"} {
		shown = append(shown, fmt.Sprintf(verb, c), fmt.Sprintf(verb, keyOpt), fmt.Sprintf(verb, agentOpt))
		shown = append(shown, fmt.Sprintf(verb, []Option{keyOpt, agentOpt}), fmt.Sprintf(verb, c.cred))
	}
	shown = append(shown, fmt.Sprintf("%v", *c), fmt.Sprintf("%+v", *c), fmt.Sprintf("%#v", *c))
	shown = append(shown, c.String(), c.GoString(), keyOpt.String(), keyOpt.GoString(), fmt.Sprint(c.Gates))

	_, err := c.Me(context.Background())
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("err = %v, want ErrAuthentication", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatal("want *APIError")
	}
	shown = append(shown, err.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%#v", apiErr), string(apiErr.Payload), apiErr.Message)

	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	c2, _ := newTestClient(t, deadURL)
	_, err = c2.Me(context.Background())
	shown = append(shown, err.Error(), fmt.Sprintf("%+v", err))

	for _, s := range shown {
		if strings.Contains(s, testKey) || strings.Contains(s, agentKey) {
			t.Fatalf("a credential was printed: %s", s)
		}
	}
	if !strings.Contains(c.String(), "api_key from option") {
		t.Errorf("String = %q, want the credential's kind and source", c.String())
	}
}

// tlsServer starts an https server on 127.0.0.1 with httptest's self-signed certificate.
func tlsServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		writeJSON(w, http.StatusOK, `{"ok":true}`)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0) // the failed handshake is expected
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, hits
}

func TestTLSVerifiedWithoutCABundle(t *testing.T) {
	srv, hits := tlsServer(t)
	c, sleeps := newTestClient(t, srv.URL)
	_, err := c.Me(context.Background())
	var ne *NetworkError
	if !errors.As(err, &ne) {
		t.Fatalf("err = %v, want *NetworkError for an untrusted certificate", err)
	}
	if !strings.Contains(err.Error(), "ARIBOT_CA_BUNDLE") {
		t.Errorf("err = %v, want a hint about ARIBOT_CA_BUNDLE", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the request reached a server whose certificate is not trusted")
	}
	if len(sleeps.all()) != 0 {
		t.Fatal("a TLS failure must not be retried")
	}
	tr, ok := c.hc.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS verification must be on")
	}
	if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("TLS 1.2 or later is required")
	}
}

func TestCABundleTrustsPrivateCA(t *testing.T) {
	srv, hits := tlsServer(t)
	dir := t.TempDir()
	bundle := filepath.Join(dir, "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(bundle, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	clearEnv(t)
	t.Setenv("ARIBOT_CA_BUNDLE", bundle)
	c, err := New(WithBaseURL(srv.URL), WithAPIKey(testKey))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Me(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got["ok"] != true || hits.Load() != 1 {
		t.Fatalf("body %v, hits %d", got, hits.Load())
	}
	if c.hc.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Fatal("TLS verification must stay on with a CA bundle")
	}
}

func TestCABundleErrors(t *testing.T) {
	dir := t.TempDir()
	notPEM := filepath.Join(dir, "not.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{notPEM, filepath.Join(dir, "missing.pem")} {
		clearEnv(t)
		t.Setenv("ARIBOT_CA_BUNDLE", path)
		if _, err := New(WithAPIKey(testKey)); !errors.Is(err, ErrConfig) {
			t.Errorf("ARIBOT_CA_BUNDLE=%s: err = %v, want ErrConfig", path, err)
		}
	}
}

func TestGatewayUsesOnlyTheAgentKey(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusOK, `{"allowed":true,"decision":"allow","reason":"rule","decision_id":9,"rule":{"tool":"crm.*","effect":"allow","scope":"agent"},"permit":"p.q.r","permit_expires_in":60,"extra":1}`)
	})
	c, _ := newTestClient(t, f.URL, WithAgentKey("agk_test_1"))
	d, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: "crm.read_contact", Resource: "contact:1", Args: map[string]any{"id": 1}})
	if err != nil {
		t.Fatal(err)
	}
	r := f.last(t)
	if r.method != http.MethodPost || r.path != "/aribot-api/v2/gateway/decide/" {
		t.Fatalf("%s %s", r.method, r.path)
	}
	if got := r.header.Get("Authorization"); got != "Bearer agk_test_1" {
		t.Errorf("Authorization = %q", got)
	}
	if got := r.header.Get("X-API-Key"); got != "" {
		t.Errorf("the company key was sent to the gateway: %q", got)
	}
	if string(r.body) != `{"args":{"id":1},"resource":"contact:1","tool":"crm.read_contact"}` {
		t.Errorf("body = %s", r.body)
	}
	if !d.Allowed || d.Decision != "allow" || d.DecisionID != 9 || d.Rule == nil || d.Rule.Scope != "agent" || d.PermitExpiresIn != 60 {
		t.Errorf("decision = %+v", d)
	}
	if !strings.Contains(string(d.Raw), `"extra":1`) {
		t.Errorf("Raw = %s", d.Raw)
	}
}

func TestGatewayAgentKeyFromEnvironment(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusOK, `{"allowed":false,"decision":"block"}`)
	})
	clearEnv(t)
	t.Setenv("ARIBOT_AGENT_KEY", "agk_env_1")
	c, err := New(WithBaseURL(f.URL)) // no company credential at all
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasAgentKey() {
		t.Fatal("HasAgentKey = false")
	}
	d, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed {
		t.Fatal("Allowed = true")
	}
	if got := f.last(t).header.Get("Authorization"); got != "Bearer agk_env_1" {
		t.Errorf("Authorization = %q", got)
	}
}

func TestGatewayRefusals(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusServiceUnavailable, `{"allowed":false,"decision":"block","reason":"governance_unavailable"}`)
	})
	c, sleeps := newTestClient(t, f.URL) // no agent key
	if _, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: "x"}); !errors.Is(err, ErrConfig) {
		t.Fatalf("without an agent key: err = %v, want ErrConfig", err)
	}
	if f.count() != 0 {
		t.Fatal("a request was sent without an agent key")
	}

	c, sleeps = newTestClient(t, f.URL, WithAgentKey("agk_test_1"))
	if _, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: ""}); !errors.Is(err, ErrConfig) {
		t.Errorf("empty tool: err = %v", err)
	}
	if _, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: "x", Resource: strings.Repeat("r", 301)}); !errors.Is(err, ErrConfig) {
		t.Errorf("long resource: err = %v", err)
	}
	if _, err := c.Gateway.Decide(context.Background(), AgentDecideRequest{Tool: "x", Resource: strings.Repeat("é", 300)}); !errors.Is(err, ErrServer) {
		t.Errorf("300 characters must be accepted; err = %v", err)
	}
	if f.count() != 1 || len(sleeps.all()) != 0 {
		t.Fatalf("the decision call must be sent once: %d requests, %d sleeps", f.count(), len(sleeps.all()))
	}
}
