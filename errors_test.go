package aribot

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

var allSentinels = []error{
	ErrAuthentication, ErrLicenseRequired, ErrPermissionDenied, ErrNotFound,
	ErrConflict, ErrValidation, ErrRateLimited, ErrServer,
}

func TestEachStatusMatchesItsSentinel(t *testing.T) {
	cases := []struct {
		status int
		want   error // nil: no sentinel
	}{
		{400, ErrValidation},
		{401, ErrAuthentication},
		{402, ErrLicenseRequired},
		{403, ErrPermissionDenied},
		{404, ErrNotFound},
		{409, ErrConflict},
		{410, nil},
		{422, ErrValidation},
		{429, ErrRateLimited},
		{500, ErrServer},
		{501, ErrServer},
		{502, ErrServer},
		{503, ErrServer},
		{504, ErrServer},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
				writeJSON(w, tc.status, `{"detail":"reason text","code":"some_code"}`)
			})
			c, _ := newTestClient(t, f.URL)
			_, err := c.Me(context.Background())
			var apiErr *APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("err = %v, want *APIError", err)
			}
			if apiErr.StatusCode != tc.status || apiErr.Code != "some_code" || apiErr.Message != "reason text" {
				t.Errorf("APIError = %+v", apiErr)
			}
			if apiErr.Method != http.MethodGet || apiErr.Path != "/v1/users/me/" {
				t.Errorf("Method, Path = %q, %q", apiErr.Method, apiErr.Path)
			}
			if string(apiErr.Payload) != `{"detail":"reason text","code":"some_code"}` {
				t.Errorf("Payload = %s", apiErr.Payload)
			}
			for _, s := range allSentinels {
				if got := errors.Is(err, s); got != (s == tc.want) {
					t.Errorf("errors.Is(err, %v) = %v", s, got)
				}
			}
			if errors.Is(err, ErrConfig) {
				t.Error("an HTTP error must not match ErrConfig")
			}
		})
	}
}

func TestErrorCodeFromErrorField(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusPaymentRequired, `{"error":"license_required","required_features":["agent_gateway"]}`)
	})
	c, _ := newTestClient(t, f.URL)
	_, err := c.Me(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !errors.Is(err, ErrLicenseRequired) {
		t.Fatalf("err = %v", err)
	}
	if apiErr.Code != "license_required" {
		t.Errorf("Code = %q", apiErr.Code)
	}
	if apiErr.Message != "license_required" {
		t.Errorf("Message = %q", apiErr.Message)
	}
}

func TestErrorWithNonJSONBody(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html>Not Found</html>"))
	})
	c, _ := newTestClient(t, f.URL)
	_, err := c.Me(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	if apiErr.Payload != nil || apiErr.Code != "" || apiErr.Message != "not found" {
		t.Errorf("APIError = %+v", apiErr)
	}
	if got := err.Error(); got != "aribot: GET /v1/users/me/ -> HTTP 404: not found" {
		t.Errorf("Error() = %q", got)
	}
}

func TestRateLimitedCarriesRetryAfter(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		w.Header().Set("Retry-After", "45")
		writeJSON(w, http.StatusTooManyRequests, `{"error":"rate_limited"}`)
	})
	c, sleeps := newTestClient(t, f.URL)
	_, err := c.Me(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v", err)
	}
	if apiErr.RetryAfter != 45*time.Second {
		t.Errorf("RetryAfter = %v, want the server's 45s", apiErr.RetryAfter)
	}
	if d := sleeps.all(); len(d) != 2 || d[0] != 30*time.Second || d[1] != 30*time.Second {
		t.Errorf("sleeps = %v, want two 30 s waits (capped)", d)
	}
}

func TestLicenseRequiredOnWriteIsNotRetried(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, r *http.Request, n int) {
		writeJSON(w, http.StatusPaymentRequired, `{"error":"license_required"}`)
	})
	c, sleeps := newTestClient(t, f.URL)
	_, err := c.Gates.Decide(context.Background(), GateDecideRequest{GateConfigID: 1, Gate: "build", HeadSHA: "ab"})
	if !errors.Is(err, ErrLicenseRequired) {
		t.Fatalf("err = %v", err)
	}
	if f.count() != 1 || len(sleeps.all()) != 0 {
		t.Fatal("a 402 must not be retried")
	}
}

func TestConfigErrorMatchesErrConfig(t *testing.T) {
	err := configErr("bad")
	if !errors.Is(err, ErrConfig) || errors.Is(err, ErrServer) {
		t.Fatalf("configErr does not match ErrConfig only: %v", err)
	}
	if err.Error() != "aribot: bad" {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestNetworkErrorUnwraps(t *testing.T) {
	inner := context.DeadlineExceeded
	err := error(&NetworkError{Method: "GET", Path: "/x/", Err: inner})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("NetworkError must unwrap to its cause")
	}
	for _, s := range allSentinels {
		if errors.Is(err, s) {
			t.Errorf("a network error matched %v", s)
		}
	}
}
