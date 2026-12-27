package aribot

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// A fake key for tests only. It has no dots, so it is sent as an API key.
const testKey = "ak_test_0123456789abcdefSECRET"

// recorded is one request the fake server received.
type recorded struct {
	method      string
	path        string // escaped path, including /aribot-api
	query       string
	body        []byte
	contentType string
	header      http.Header
}

// fakeServer is an httptest server (plain http on 127.0.0.1) that records every request.
type fakeServer struct {
	*httptest.Server
	mu      sync.Mutex
	reqs    []recorded
	handler func(w http.ResponseWriter, r *http.Request, n int)
}

func newFake(t *testing.T, h func(w http.ResponseWriter, r *http.Request, n int)) *fakeServer {
	t.Helper()
	f := &fakeServer{handler: h}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recorded{
		method:      r.Method,
		path:        r.URL.EscapedPath(),
		query:       r.URL.RawQuery,
		body:        body,
		contentType: r.Header.Get("Content-Type"),
		header:      r.Header.Clone(),
	})
	n := len(f.reqs)
	f.mu.Unlock()
	if f.handler != nil {
		f.handler(w, r, n)
		return
	}
	writeJSON(w, http.StatusOK, `{}`)
}

func (f *fakeServer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func (f *fakeServer) last(t *testing.T) recorded {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("the server received no request")
	}
	return f.reqs[len(f.reqs)-1]
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// clearEnv unsets every variable the SDK reads, for the duration of the test.
func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"ARIBOT_API_KEY", "ARIBOT_TOKEN", "ARIBOT_AGENT_KEY", "ARIBOT_CA_BUNDLE"} {
		t.Setenv(k, "")
	}
}

// sleepRecorder replaces the client's sleep so that retries are instant and observable.
type sleepRecorder struct {
	mu     sync.Mutex
	delays []time.Duration
}

func (s *sleepRecorder) sleep(ctx context.Context, d time.Duration) error {
	s.mu.Lock()
	s.delays = append(s.delays, d)
	s.mu.Unlock()
	return ctx.Err()
}

func (s *sleepRecorder) all() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.delays...)
}

// newTestClient clears the environment and returns a client for base with the test key.
func newTestClient(t *testing.T, base string, opts ...Option) (*Client, *sleepRecorder) {
	t.Helper()
	clearEnv(t)
	all := append([]Option{WithBaseURL(base), WithAPIKey(testKey)}, opts...)
	c, err := New(all...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rec := &sleepRecorder{}
	c.sleep = rec.sleep
	return c, rec
}
