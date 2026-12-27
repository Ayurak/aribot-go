package aribot

import (
	"context"
	"net/http"
)

// MultiAgentService is the AI architecture assistants and the multi-agent workflow. Every
// options map adds fields to the JSON body and may be nil; the named arguments win.
type MultiAgentService struct{ c *Client }

// ExecuteWorkflow calls POST /v2/threat-modeling/v2/multi-agent/workflow/.
func (s *MultiAgentService) ExecuteWorkflow(ctx context.Context, workflowType string, workflowContext, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := merge(map[string]any{"workflow_type": workflowType, "context": orEmpty(workflowContext)}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/v2/multi-agent/workflow/"), nil, body, opts)
}

// AIAssistant calls POST /v2/threat-modeling/ai/assistant/. assistantContext is sent as
// "context" and may be nil.
func (s *MultiAgentService) AIAssistant(ctx context.Context, message string, assistantContext, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{"message": message}
	if assistantContext != nil {
		body["context"] = assistantContext
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ai/assistant/"), nil, merge(body, options), opts)
}

// GenerateArchitecture calls POST /v2/threat-modeling/ai/generate-architecture/.
func (s *MultiAgentService) GenerateArchitecture(ctx context.Context, description string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := merge(map[string]any{"description": description}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ai/generate-architecture/"), nil, body, opts)
}

// AnalyzeSecurity calls POST /v2/threat-modeling/ai/analyze-security/. diagramID may be empty.
func (s *MultiAgentService) AnalyzeSecurity(ctx context.Context, diagramID string, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := map[string]any{}
	if diagramID != "" {
		body["diagram_id"] = diagramID
	}
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ai/analyze-security/"), nil, merge(body, options), opts)
}

// VoiceToArchitecture calls POST /v2/threat-modeling/ai/voice-to-architecture/: an
// architecture from the transcript of a spoken description. metadata may be nil.
func (s *MultiAgentService) VoiceToArchitecture(ctx context.Context, voiceText string, metadata, options map[string]any, opts ...CallOption) (map[string]any, error) {
	body := merge(map[string]any{"voice_text": voiceText, "voice_metadata": orEmpty(metadata)}, options)
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ai/voice-to-architecture/"), nil, body, opts)
}

// Analyze calls POST /v2/threat-modeling/ai-agents/analyze/: the AI agent analysis. fields
// is sent as the JSON body.
func (s *MultiAgentService) Analyze(ctx context.Context, fields map[string]any, opts ...CallOption) (map[string]any, error) {
	return s.c.object(ctx, http.MethodPost, route("/v2/threat-modeling/ai-agents/analyze/"), nil, orEmpty(fields), opts)
}
