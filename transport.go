package aribot

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Transport rules:
//
//   - every URL is <base>/aribot-api<path>;
//   - redirects are never followed (CheckRedirect returns an error), so the credential is
//     never sent to another URL;
//   - TLS is always verified; ARIBOT_CA_BUNDLE adds a CA to the system pool;
//   - only GET and HEAD are retried, on 429, 502, 503, 504 and network errors: at most
//     3 attempts, Retry-After honoured up to 30 seconds. A write is sent once unless the
//     call has WithIdempotencyKey, which is sent as Idempotency-Key.
const (
	maxAttempts      = 3
	maxRetryAfter    = 30 * time.Second
	maxResponseBytes = 256 << 20
	maxMessageRunes  = 300
)

// CallOption changes one call. Printing a CallOption shows only its name.
type CallOption struct {
	desc  string
	apply func(*callSettings)
}

// String describes the call option.
func (o CallOption) String() string {
	if o.desc == "" {
		return "aribot.CallOption"
	}
	return o.desc
}

// GoString describes the call option.
func (o CallOption) GoString() string { return o.String() }

// Format writes String for every verb.
func (o CallOption) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, o.String()) }

type callSettings struct {
	idempotencyKey    string
	idempotencyKeySet bool
}

// WithIdempotencyKey sends the Idempotency-Key header and makes a POST, PUT, PATCH or DELETE
// retryable on 429, 502, 503, 504 and network errors. Use a new random value (1 to 255
// characters, no whitespace) for each logical operation. Only endpoints that honour the
// header, such as Connector.CreateScan, are then safe to retry; on others a retried write
// can run twice.
func WithIdempotencyKey(key string) CallOption {
	return CallOption{desc: "aribot.WithIdempotencyKey(...)", apply: func(s *callSettings) {
		s.idempotencyKey = key
		s.idempotencyKeySet = true
	}}
}

func validIdempotencyKey(key string) bool {
	if key == "" || len(key) > 255 {
		return false
	}
	for _, r := range key {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

// redirectError is what CheckRedirect returns: the redirect is never followed.
type redirectError struct{ location string }

func (e *redirectError) Error() string { return "redirect to " + e.location + " refused" }

// refuseRedirect is the client's CheckRedirect. The error names only the target's scheme and
// host, so nothing from the target's path or query reaches an error message.
func refuseRedirect(req *http.Request, _ []*http.Request) error {
	return &redirectError{location: req.URL.Scheme + "://" + req.URL.Host}
}

func newHTTPClient(timeout time.Duration) (*http.Client, error) {
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if bundle := strings.TrimSpace(os.Getenv("ARIBOT_CA_BUNDLE")); bundle != "" {
		pem, err := os.ReadFile(bundle)
		if err != nil {
			return nil, configErr("ARIBOT_CA_BUNDLE: the CA file cannot be read")
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, configErr("ARIBOT_CA_BUNDLE: the file holds no PEM certificate")
		}
		cfg.RootCAs = pool
	}
	tr.TLSClientConfig = cfg
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: refuseRedirect}, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// rt is a request path with its ids already escaped, or the error from building it.
type rt struct {
	path string
	err  error
}

// route builds a request path: each %s in format takes one id, escaped as a single path
// segment. An empty id, "." or ".." is refused, so an id can never change the path.
func route(format string, ids ...string) rt {
	if strings.Count(format, "%s") != len(ids) {
		return rt{err: configErr("internal: route " + format + " has the wrong number of ids")}
	}
	args := make([]any, len(ids))
	for i, id := range ids {
		if id == "" || id == "." || id == ".." {
			return rt{err: configErr("an id in the request path is empty")}
		}
		args[i] = url.PathEscape(id)
	}
	if len(ids) == 0 {
		return rt{path: format}
	}
	return rt{path: fmt.Sprintf(format, args...)}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// Filters are extra query parameters, for the calls that accept them.
type Filters map[string]string

func (f Filters) addTo(q url.Values) url.Values {
	if len(f) == 0 {
		return q
	}
	if q == nil {
		q = url.Values{}
	}
	for k, v := range f {
		if k != "" && v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// params builds query parameters, skipping empty strings and non-positive numbers.
type params url.Values

func (p params) str(k, v string) params {
	if v != "" {
		url.Values(p).Set(k, v)
	}
	return p
}

func (p params) num(k string, n int64) params {
	if n > 0 {
		url.Values(p).Set(k, itoa(n))
	}
	return p
}

func (p params) values() url.Values { return url.Values(p) }

func newParams() params { return params(url.Values{}) }

// pageParams sends page (0 means 1) and limit (0 is not sent).
func pageParams(page, limit int) url.Values {
	if page <= 0 {
		page = 1
	}
	return newParams().num("page", int64(page)).num("limit", int64(limit)).values()
}

// UploadFile is a file sent in a multipart upload. Name is the file name the server sees
// (only its base name is sent); Content is read once.
type UploadFile struct {
	Name    string
	Content io.Reader
}

type formField struct{ key, value string }

// baseName is the file name the server sees: the last path element, or "upload".
func baseName(name string) string {
	n := path.Base(strings.ReplaceAll(name, "\\", "/"))
	if n == "." || n == "/" || n == "" {
		return "upload"
	}
	return n
}

func buildMultipart(fields []formField, fileField string, files []UploadFile) ([]byte, string, error) {
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for _, f := range fields {
		if f.value == "" {
			continue
		}
		if err := w.WriteField(f.key, f.value); err != nil {
			return nil, "", configErr("could not build the upload: " + err.Error())
		}
	}
	for _, f := range files {
		if f.Content == nil {
			return nil, "", configErr("an UploadFile has no Content")
		}
		name := baseName(f.Name)
		part, err := w.CreateFormFile(fileField, name)
		if err != nil {
			return nil, "", configErr("could not build the upload: " + err.Error())
		}
		if _, err := io.Copy(part, f.Content); err != nil {
			return nil, "", fmt.Errorf("aribot: reading %s for the upload: %w", name, err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", configErr("could not build the upload: " + err.Error())
	}
	return buf.Bytes(), w.FormDataContentType(), nil
}

// request is one API call before it is sent.
type request struct {
	method      string
	path        string
	query       url.Values
	body        []byte
	contentType string
	agent       bool // authenticate with the agent key
}

var retryStatuses = map[int]bool{429: true, 502: true, 503: true, 504: true}

// do sends the request with the retry rules and returns the body of a 1xx/2xx response.
func (c *Client) do(ctx context.Context, r *request, opts []CallOption) ([]byte, error) {
	if ctx == nil {
		return nil, configErr("a nil context.Context was passed")
	}
	var cs callSettings
	for _, o := range opts {
		if o.apply != nil {
			o.apply(&cs)
		}
	}
	cred := c.cred
	if r.agent {
		cred = c.agent
		if cred == nil {
			return nil, configErr("an agent key is required: use WithAgentKey or set ARIBOT_AGENT_KEY")
		}
	} else if cred == nil {
		return nil, configErr("no credential: use WithAPIKey, or set ARIBOT_API_KEY or ARIBOT_TOKEN")
	}
	method := strings.ToUpper(r.method)
	retryable := method == http.MethodGet || method == http.MethodHead
	if cs.idempotencyKeySet {
		if !validIdempotencyKey(cs.idempotencyKey) {
			return nil, configErr("the idempotency key must be 1 to 255 printable ASCII characters with no whitespace")
		}
		retryable = true
	}
	full := c.baseURL + apiPrefix + r.path
	if len(r.query) > 0 {
		full += "?" + r.query.Encode()
	}
	attempts := 1
	if retryable {
		attempts = maxAttempts
	}
	for attempt := 1; ; attempt++ {
		var body io.Reader
		if r.body != nil {
			body = bytes.NewReader(r.body)
		}
		req, err := http.NewRequestWithContext(ctx, method, full, body)
		if err != nil {
			return nil, configErr("could not build the request " + method + " " + r.path)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", userAgent)
		if r.contentType != "" {
			req.Header.Set("Content-Type", r.contentType)
		}
		if cs.idempotencyKeySet {
			req.Header.Set("Idempotency-Key", cs.idempotencyKey)
		}
		if cred.kind == kindAPIKey {
			req.Header.Set("X-API-Key", cred.value)
		} else {
			req.Header.Set("Authorization", "Bearer "+cred.value)
		}

		resp, err := c.hc.Do(req)
		if err != nil {
			var re *redirectError
			if errors.As(err, &re) {
				return nil, fmt.Errorf("aribot: %s %s: %s; redirects are never followed, check the base URL: %w",
					method, r.path, re.Error(), ErrRedirectRefused)
			}
			if ctx.Err() != nil {
				return nil, &NetworkError{Method: method, Path: r.path, Err: ctx.Err()}
			}
			inner := unwrapURLError(err)
			if isTLSError(inner) {
				return nil, &NetworkError{Method: method, Path: r.path, Err: inner,
					hint: "TLS verification failed; for a private CA set ARIBOT_CA_BUNDLE to its PEM file"}
			}
			if attempt < attempts {
				if serr := c.sleep(ctx, backoff(attempt)); serr != nil {
					return nil, &NetworkError{Method: method, Path: r.path, Err: serr}
				}
				continue
			}
			return nil, &NetworkError{Method: method, Path: r.path, Err: inner}
		}

		data, readErr := readLimited(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, fmt.Errorf("aribot: %s %s -> HTTP %d redirect refused; redirects are never followed, check the base URL: %w",
				method, r.path, resp.StatusCode, ErrRedirectRefused)
		}
		if retryStatuses[resp.StatusCode] && attempt < attempts {
			if serr := c.sleep(ctx, retryDelay(resp.Header, attempt)); serr != nil {
				return nil, &NetworkError{Method: method, Path: r.path, Err: serr}
			}
			continue
		}
		if resp.StatusCode >= 400 {
			return nil, c.apiError(method, r.path, resp, data, cred)
		}
		if readErr != nil {
			if ctx.Err() == nil && attempt < attempts {
				if serr := c.sleep(ctx, backoff(attempt)); serr != nil {
					return nil, &NetworkError{Method: method, Path: r.path, Err: serr}
				}
				continue
			}
			return nil, &NetworkError{Method: method, Path: r.path, Err: readErr}
		}
		return data, nil
	}
}

func readLimited(body io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("the response is larger than 256 MiB")
	}
	return data, nil
}

func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

func isTLSError(err error) bool {
	var cv *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	return errors.As(err, &cv) || errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci)
}

// backoff is the wait before retry number attempt when the server gave no Retry-After.
func backoff(attempt int) time.Duration {
	return time.Duration(1<<uint(attempt-1)) * time.Second
}

// retryDelay honours Retry-After (seconds or an HTTP date), capped at 30 seconds.
func retryDelay(h http.Header, attempt int) time.Duration {
	d, ok := parseRetryAfter(h.Get("Retry-After"))
	if !ok {
		d = backoff(attempt)
	}
	if d < 0 {
		d = 0
	}
	if d > maxRetryAfter {
		d = maxRetryAfter
	}
	return d
}

func parseRetryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseFloat(v, 64); err == nil {
		if secs < 0 || math.IsNaN(secs) {
			return 0, false
		}
		if secs > 24*3600 {
			secs = 24 * 3600
		}
		return time.Duration(secs * float64(time.Second)), true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

var defaultMessages = map[int]string{
	401: "the credential is missing, expired or revoked",
	402: "licence required; ask your company admin to enable this feature",
	403: "this user or key may not do this",
	404: "not found",
	409: "conflict",
	429: "rate limited",
}

func (c *Client) apiError(method, p string, resp *http.Response, data []byte, cred *credential) *APIError {
	data = scrub(data, cred)
	e := &APIError{StatusCode: resp.StatusCode, Method: method, Path: p}
	if resp.StatusCode == 429 {
		if d, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
			e.RetryAfter = d
		}
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && json.Valid(trimmed) {
		e.Payload = json.RawMessage(trimmed)
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil && obj != nil {
			e.Code = codeOf(obj)
			e.Message = reasonOf(obj)
		}
	}
	if e.Message == "" {
		e.Message = defaultMessages[resp.StatusCode]
	}
	return e
}

// scrub removes the credential from a response body before it is kept in an error.
func scrub(data []byte, cred *credential) []byte {
	if cred == nil || cred.value == "" || !bytes.Contains(data, []byte(cred.value)) {
		return data
	}
	return bytes.ReplaceAll(data, []byte(cred.value), []byte("[redacted]"))
}

func codeOf(obj map[string]any) string {
	if s, ok := obj["code"].(string); ok && s != "" {
		return s
	}
	if s, ok := obj["error"].(string); ok && isCode(s) {
		return s
	}
	return ""
}

func isCode(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return false
		}
	}
	return true
}

func reasonOf(obj map[string]any) string {
	for _, k := range []string{"detail", "message", "error"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return truncate(strings.TrimSpace(s), maxMessageRunes)
		}
	}
	return ""
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// call sends a request with an optional JSON body.
func (c *Client) call(ctx context.Context, method string, p rt, q url.Values, body any, opts []CallOption) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	r := &request{method: method, path: p.path, query: q}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, configErr("could not encode the request body: " + err.Error())
		}
		r.body = b
		r.contentType = "application/json"
	}
	return c.do(ctx, r, opts)
}

// upload sends a multipart request.
func (c *Client) upload(ctx context.Context, p rt, fields []formField, fileField string, files []UploadFile, opts []CallOption) ([]byte, error) {
	if p.err != nil {
		return nil, p.err
	}
	if len(files) == 0 {
		return nil, configErr("at least one file is required")
	}
	body, ctype, err := buildMultipart(fields, fileField, files)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, &request{method: http.MethodPost, path: p.path, body: body, contentType: ctype}, opts)
}

// object calls and decodes a JSON object (nil for an empty body).
func (c *Client) object(ctx context.Context, method string, p rt, q url.Values, body any, opts []CallOption) (map[string]any, error) {
	data, err := c.call(ctx, method, p, q, body, opts)
	if err != nil {
		return nil, err
	}
	return decodeObject(method, p.path, data)
}

// raw calls and returns the JSON body as it is (nil for an empty body).
func (c *Client) raw(ctx context.Context, method string, p rt, q url.Values, body any, opts []CallOption) (json.RawMessage, error) {
	data, err := c.call(ctx, method, p, q, body, opts)
	if err != nil {
		return nil, err
	}
	return decodeRaw(method, p.path, data)
}

// none calls and discards the body.
func (c *Client) none(ctx context.Context, method string, p rt, q url.Values, body any, opts []CallOption) error {
	_, err := c.call(ctx, method, p, q, body, opts)
	return err
}

func decodeObject(method, p string, data []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("aribot: %s %s: the response is not a JSON object: %w", method, p, err)
	}
	return out, nil
}

func decodeRaw(method, p string, data []byte) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("aribot: %s %s: the response is not JSON", method, p)
	}
	return json.RawMessage(trimmed), nil
}

// decodeInto decodes a JSON object into v.
func decodeInto(method, p string, data []byte, v any) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("aribot: %s %s: the response is empty", method, p)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("aribot: %s %s: the response is not the expected JSON: %w", method, p, err)
	}
	return nil
}

// merge returns base with extra's keys added (base wins). It never returns nil.
func merge(base map[string]any, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range extra {
		out[k] = v
	}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// orEmpty returns m, or an empty map when m is nil, so a JSON body is {} and never null.
func orEmpty(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	return m
}
