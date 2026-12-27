// Package aribot is the Go client for the Aribot API by Ayurak: security gates for code
// changes, the agent decision API for AI agents, code review against the threat model,
// pipeline security, threat modeling, compliance and remediation.
//
// It uses the Go standard library only.
//
// # Sign in
//
// Create an API key in Aribot under Company Admin > Developer & API. New finds the
// credential in this order:
//
//  1. WithAPIKey (an API key, or a JWT access token)
//  2. the ARIBOT_API_KEY environment variable
//  3. the ARIBOT_TOKEN environment variable
//
// An API key is sent as X-API-Key. A value with exactly two dots is a JWT and is sent as
// Authorization: Bearer. The agent decision API (Gateway.Decide) uses the agent's own key,
// set with WithAgentKey or ARIBOT_AGENT_KEY.
//
// # Transport
//
// The default server is https://aribot.ayurak.com; WithBaseURL takes the host only. Plain
// http is refused except for localhost, 127.0.0.1 and ::1. TLS certificates are always
// verified; ARIBOT_CA_BUNDLE adds a private CA to the system pool. Redirects are never
// followed, so the credential is never sent to another URL.
//
// Every call takes a context.Context. GET and HEAD calls are retried on 429, 502, 503, 504
// and network errors, at most 3 attempts, honouring Retry-After up to 30 seconds. Other
// calls are sent once, unless they carry WithIdempotencyKey.
//
// # Errors
//
// A response with status 400 or higher is an *APIError with StatusCode, Code, Message and
// Payload. Test it with errors.Is against ErrAuthentication (401), ErrLicenseRequired (402),
// ErrPermissionDenied (403), ErrNotFound (404), ErrConflict (409), ErrValidation (400 and
// 422), ErrRateLimited (429) and ErrServer (5xx). A failure without a response is a
// *NetworkError. Configuration and argument errors match ErrConfig.
//
// The credential never appears in an error. Printing a Client or an Option with any fmt
// verb shows only the credential's kind and source.
//
// # Results
//
// Calls whose response shape is fixed by the server return a struct (GateDecision,
// AgentDecision). Calls that return one JSON object return map[string]any. List calls return
// json.RawMessage, because the server sends either a plain list or a paginated object
// ({"results": [...]}). File downloads return []byte.
//
// Documentation: https://aribot.ayurak.com/developers/sdk/go/
package aribot
