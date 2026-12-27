package aribot

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Sentinel errors. Test for them with errors.Is; an *APIError matches the sentinel for its
// HTTP status.
var (
	// ErrAuthentication matches HTTP 401: the credential is missing, expired or revoked.
	ErrAuthentication = errors.New("aribot: authentication failed")
	// ErrLicenseRequired matches HTTP 402: the company has no active licence for this feature.
	// It is never retried.
	ErrLicenseRequired = errors.New("aribot: licence required")
	// ErrPermissionDenied matches HTTP 403: signed in, but this user or key may not do this.
	ErrPermissionDenied = errors.New("aribot: permission denied")
	// ErrNotFound matches HTTP 404.
	ErrNotFound = errors.New("aribot: not found")
	// ErrConflict matches HTTP 409.
	ErrConflict = errors.New("aribot: conflict")
	// ErrValidation matches HTTP 400 and 422: the server refused the request body or parameters.
	ErrValidation = errors.New("aribot: validation failed")
	// ErrRateLimited matches HTTP 429. The *APIError carries the server's RetryAfter when sent.
	ErrRateLimited = errors.New("aribot: rate limited")
	// ErrServer matches HTTP 5xx.
	ErrServer = errors.New("aribot: server error")
	// ErrRedirectRefused is returned when the server answers with a redirect. Redirects are
	// never followed, so the credential is never sent to another URL.
	ErrRedirectRefused = errors.New("aribot: redirect refused")
	// ErrConfig is matched by errors about the client configuration or the arguments of a
	// call: a bad base URL, a missing credential, an empty id, an invalid idempotency key.
	ErrConfig = errors.New("aribot: invalid configuration")
)

// APIError is the error for an HTTP response with status 400 or higher.
//
// StatusCode is the HTTP status. Code is the server's error code ("code" or "error" in the
// JSON body) when it sends one. Payload is the response body when it is JSON. Message is the
// server's reason ("detail", "message" or "error"), or a short default for the status.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Payload    json.RawMessage
	// RetryAfter is the wait the server asked for on a 429, or 0 when it sent none.
	RetryAfter time.Duration
	// Method and Path identify the request, for example "GET" and "/v1/tm/diagrams/".
	Method string
	Path   string
}

// Error describes the failed request. It never contains the credential.
func (e *APIError) Error() string {
	msg := fmt.Sprintf("aribot: %s %s -> HTTP %d", e.Method, e.Path, e.StatusCode)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// Is reports whether the error matches one of the status sentinels, so that
// errors.Is(err, aribot.ErrNotFound) works.
func (e *APIError) Is(target error) bool {
	switch target {
	case ErrAuthentication:
		return e.StatusCode == 401
	case ErrLicenseRequired:
		return e.StatusCode == 402
	case ErrPermissionDenied:
		return e.StatusCode == 403
	case ErrNotFound:
		return e.StatusCode == 404
	case ErrConflict:
		return e.StatusCode == 409
	case ErrValidation:
		return e.StatusCode == 400 || e.StatusCode == 422
	case ErrRateLimited:
		return e.StatusCode == 429
	case ErrServer:
		return e.StatusCode >= 500
	}
	return false
}

// NetworkError is returned when no HTTP response arrived: a connection failure, a timeout,
// a TLS verification failure or a cancelled context. Unwrap gives the underlying error, so
// errors.Is(err, context.DeadlineExceeded) works.
type NetworkError struct {
	Method string
	Path   string
	Err    error
	hint   string
}

// Error describes the failure. It never contains the credential.
func (e *NetworkError) Error() string {
	msg := fmt.Sprintf("aribot: %s %s failed: %v", e.Method, e.Path, e.Err)
	if e.hint != "" {
		msg += " (" + e.hint + ")"
	}
	return msg
}

// Unwrap returns the underlying error.
func (e *NetworkError) Unwrap() error { return e.Err }

// configError is an error in the client configuration or in a call's arguments.
type configError struct{ msg string }

func (e *configError) Error() string { return "aribot: " + e.msg }

func (e *configError) Is(target error) bool { return target == ErrConfig }

func configErr(msg string) error { return &configError{msg: msg} }
