package aribot

import (
	"context"
	"encoding/json"
	"net/http"
	"unicode/utf8"
)

// GatewayService is the agent decision API (POST /aribot-api/v2/gateway/decide/). An AI agent
// asks before it calls a tool, and the answer is the company's policy decision.
//
// It authenticates with the agent's own key (agk_..., created for the agent in Aribot), set
// with WithAgentKey or ARIBOT_AGENT_KEY and sent as Authorization: Bearer. The company API
// key is never sent on this call.
type GatewayService struct{ c *Client }

// AgentDecideRequest is the input of GatewayService.Decide.
type AgentDecideRequest struct {
	// Tool is the tool the agent wants to call, for example "crm.read_contact".
	Tool string
	// Resource is what the tool acts on, at most 300 characters. A permit or an approval
	// covers exactly this resource.
	Resource string
	// Args are the call's arguments. The server stores only their hash. Keep them small.
	// Nil sends no arguments.
	Args any
}

// AgentRule is the rule that decided, when one did.
type AgentRule struct {
	Tool   string `json:"tool"`
	Effect string `json:"effect"`
	Scope  string `json:"scope"`
}

// AgentApproval is the pending or decided approval for a call that needs a person's OK.
type AgentApproval struct {
	ID        int64  `json:"id"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"`
}

// AgentDecision is the server's answer. Allowed is the field to act on. Raw holds the whole
// response, including fields this struct does not name.
type AgentDecision struct {
	Allowed         bool           `json:"allowed"`
	Decision        string         `json:"decision"`
	Reason          string         `json:"reason"`
	Detail          string         `json:"detail"`
	Mode            string         `json:"mode"`
	WouldBlock      bool           `json:"would_block"`
	Agent           string         `json:"agent"`
	Tool            string         `json:"tool"`
	DecisionID      int64          `json:"decision_id"`
	Rule            *AgentRule     `json:"rule"`
	Approval        *AgentApproval `json:"approval"`
	Permit          string         `json:"permit"`
	PermitExpiresIn int64          `json:"permit_expires_in"`

	Raw json.RawMessage `json:"-"`
}

// Decide calls POST /v2/gateway/decide/: may this agent call req.Tool on req.Resource now?
//
// Fail closed: when Decide returns an error, treat the action as blocked. A 503 (ErrServer)
// means the server could not make the decision. The call is sent once and never retried.
func (s *GatewayService) Decide(ctx context.Context, req AgentDecideRequest) (*AgentDecision, error) {
	if req.Tool == "" {
		return nil, configErr("the tool name is required")
	}
	if utf8.RuneCountInString(req.Resource) > 300 {
		return nil, configErr("the resource must be at most 300 characters")
	}
	body := map[string]any{"tool": req.Tool, "resource": req.Resource}
	if req.Args != nil {
		body["args"] = req.Args
	}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, configErr("could not encode the request body: " + err.Error())
	}
	const p = "/v2/gateway/decide/"
	data, err := s.c.do(ctx, &request{method: http.MethodPost, path: p, body: b, contentType: "application/json", agent: true}, nil)
	if err != nil {
		return nil, err
	}
	var d AgentDecision
	if err := decodeInto(http.MethodPost, p, data, &d); err != nil {
		return nil, err
	}
	d.Raw = json.RawMessage(data)
	return &d, nil
}
