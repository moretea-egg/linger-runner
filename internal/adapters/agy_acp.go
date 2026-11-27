package adapters

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/moretea-egg/linger-runner/internal/isolation"
	"github.com/moretea-egg/linger-runner/internal/sandbox"
)

// Semantic failure markers defined by r5 section 4.1 / INV-06 / R5-09.
var acpSemanticFailurePatterns = []string{
	"Failed to rebuild agent:",
	"⚠ agent executor error",
	"⚠ UNAUTHENTICATED",
}

// Known explicitly auto-checkable non-interactive permission kinds (never includes interaction_*).
var knownSafeACPPermissionKinds = map[string]bool{
	"read_only_stat": true,
	"read_only_list": true,
}

// ErrACPArgumentViolation indicates a forbidden agy invocation pattern.
var ErrACPArgumentViolation = errors.New("agy acp invocation violates r5 constraints")

// ACPConfig describes a Stage 2 or Stage 4A agy acp launch.
type ACPConfig struct {
	TicketID      string
	RunID         string
	Stage         string
	ExecutionRole string
	BinaryPath    string
	Allowlist     *sandbox.BinaryAllowlist
}

// BuildACPCommand validates and constructs the strict `[approved_agy_realpath, "acp"]` invocation.
func BuildACPCommand(cfg ACPConfig) (sandbox.ValidatedCommand, error) {
	if cfg.Stage != "2" && cfg.Stage != "4A" {
		return sandbox.ValidatedCommand{}, fmt.Errorf("%w: agy acp only runs in stages 2 or 4A (got %q)", ErrACPArgumentViolation, cfg.Stage)
	}
	return sandbox.ValidateCommand(sandbox.CommandSpec{
		TicketID:      cfg.TicketID,
		RunID:         cfg.RunID,
		Stage:         cfg.Stage,
		ExecutionRole: cfg.ExecutionRole,
		WorkerCLI:     "agy",
		LogicalBinary: "agy",
		BinaryPath:    cfg.BinaryPath,
		Args:          []string{"acp"},
	}, cfg.Allowlist)
}

// PermissionOption represents one structured choice offered by session/request_permission.
type PermissionOption struct {
	OptionID string `json:"optionId"`
	Label    string `json:"label,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// ACPPermissionRequest captures an interactive or unknown permission request requiring human review.
type ACPPermissionRequest struct {
	RPCID           any                `json:"rpc_id"`
	ToolCallID      string             `json:"tool_call_id"`
	RequestKind     string             `json:"request_kind"`
	SecurityWarning string             `json:"security_warning,omitempty"`
	Options         []PermissionOption `json:"options"`
	RedactedContext string             `json:"redacted_context_json"`
}

// ACPFrameResult summarizes parsed streaming JSON-RPC output from agy acp.
type ACPFrameResult struct {
	ValidForWatchdog      bool
	SessionID             string
	Method                string
	EndTurn               bool
	ReactiveWakeups       int
	SemanticFailureReason string
	PermissionRequest     *ACPPermissionRequest
	Normalized            map[string]any
}

// BuildACPInitializeRequest builds the JSON-RPC 2.0 initialize frame with withheldCommands: ["logout"].
func BuildACPInitializeRequest(id int, runID string) ([]byte, error) {
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": 1,
			"run_id":          runID,
			"clientInfo": map[string]any{
				"name":    "linger-runner",
				"version": "0.1.0-m1",
			},
			"clientCapabilities": map[string]any{
				"withheldCommands": []string{"logout"},
			},
		},
	}
	return json.Marshal(req)
}

// BuildACPSessionNewRequest builds the JSON-RPC 2.0 session/new frame.
func BuildACPSessionNewRequest(id int, cwd string) ([]byte, error) {
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "session/new",
		"params": map[string]any{
			"cwd":        cwd,
			"mcpServers": []any{},
		},
	}
	return json.Marshal(req)
}

// BuildACPPromptRequest builds the JSON-RPC 2.0 session/prompt frame.
func BuildACPPromptRequest(id int, sessionID, promptText string) ([]byte, error) {
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  "session/prompt",
		"params": map[string]any{
			"sessionId": sessionID,
			"prompt": []map[string]any{
				{
					"type": "text",
					"text": promptText,
				},
			},
		},
	}
	return json.Marshal(req)
}

// BuildPermissionResponse encodes the JSON-RPC 2.0 response writing the human-approved
// optionId back to agy acp stdin.
func BuildPermissionResponse(rpcID any, optionID string) ([]byte, error) {
	if rpcID == nil || strings.TrimSpace(optionID) == "" {
		return nil, fmt.Errorf("rpcID and optionID are required")
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      rpcID,
		"result": map[string]any{
			"outcome": map[string]any{
				"outcome":  "selected",
				"optionId": optionID,
			},
		},
	}
	return json.Marshal(resp)
}

// NormalizeACPFields recursively normalizes drifted agy acp field names
// (CommandLine -> command_line, Cwd -> working_dir, exitCode -> exit_code).
func NormalizeACPFields(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		normKey := k
		switch k {
		case "CommandLine":
			normKey = "command_line"
		case "Cwd":
			normKey = "working_dir"
		case "exitCode":
			normKey = "exit_code"
		}
		out[normKey] = normalizeACPValue(v)
	}
	return out
}

func normalizeACPValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return NormalizeACPFields(tv)
	case []any:
		res := make([]any, len(tv))
		for i, item := range tv {
			res[i] = normalizeACPValue(item)
		}
		return res
	default:
		return v
	}
}

// DetectSemanticFailure checks raw text against r5 section 4.1 semantic failure latches.
func DetectSemanticFailure(text string) string {
	for _, pat := range acpSemanticFailurePatterns {
		if strings.Contains(text, pat) {
			return pat
		}
	}
	return ""
}

// ParseACPLine parses one stdout line from agy acp, checking frame attribution for watchdog feeding,
// detecting semantic failures (even before end_turn / exit 0), and extracting permission requests.
func ParseACPLine(line []byte, expectedRunID, expectedSessionID string, envSecrets []string) ACPFrameResult {
	var res ACPFrameResult
	rawText := strings.TrimSpace(string(line))
	if rawText == "" {
		return res
	}

	// Always inspect raw text for semantic failure markers even if wrapped in a notification payload.
	if reason := DetectSemanticFailure(rawText); reason != "" {
		res.SemanticFailureReason = reason
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(rawText), &obj); err != nil {
		return res
	}

	norm := NormalizeACPFields(obj)
	res.Normalized = norm

	jsonrpc, _ := norm["jsonrpc"].(string)
	method, _ := norm["method"].(string)
	res.Method = method
	_, hasID := norm["id"]
	_, hasResult := norm["result"]
	_, hasErr := norm["error"]
	params, _ := norm["params"].(map[string]any)
	resultMap, _ := norm["result"].(map[string]any)

	// Extract attribution fields.
	frameRunID := extractStringField(norm, "run_id")
	if frameRunID == "" && params != nil {
		frameRunID = extractStringField(params, "run_id")
	}
	sessionID := ""
	if params != nil {
		sessionID = extractStringField(params, "sessionId")
		if sessionID == "" {
			sessionID = extractStringField(params, "session_id")
		}
	}
	if sessionID == "" && resultMap != nil {
		sessionID = extractStringField(resultMap, "sessionId")
		if sessionID == "" {
			sessionID = extractStringField(resultMap, "session_id")
		}
	}
	res.SessionID = sessionID

	// Attribution check: only valid JSON-RPC 2.0 frames matching expectedRunID / expectedSessionID feed watchdog.
	if jsonrpc == "2.0" && (method != "" || (hasID && (hasResult || hasErr))) {
		attributable := true
		if expectedRunID != "" && frameRunID != "" && frameRunID != expectedRunID {
			attributable = false
		}
		if expectedSessionID != "" && sessionID != "" && sessionID != expectedSessionID {
			attributable = false
		}
		res.ValidForWatchdog = attributable
	}

	// Inspect structured result fields (end_turn, reactiveWakeups).
	if resultMap != nil {
		if stopReason := extractStringField(resultMap, "stopReason"); stopReason == "end_turn" {
			res.EndTurn = true
		}
		if rw, ok := resultMap["reactiveWakeups"].(float64); ok {
			res.ReactiveWakeups = int(rw)
		}
	}

	// Detect session/request_permission requiring human approval (INV-07 / R5-08).
	if method == "session/request_permission" && params != nil {
		perm := extractPermissionRequest(norm["id"], params, envSecrets)
		if strings.HasPrefix(perm.ToolCallID, "interaction_") || !knownSafeACPPermissionKinds[perm.RequestKind] {
			res.PermissionRequest = &perm
		}
	}

	return res
}

func extractPermissionRequest(rpcID any, params map[string]any, envSecrets []string) ACPPermissionRequest {
	toolCall, _ := params["toolCall"].(map[string]any)
	toolCallID := extractStringField(params, "toolCallId")
	if toolCallID == "" && toolCall != nil {
		toolCallID = extractStringField(toolCall, "toolCallId")
	}

	reqKind := extractStringField(params, "kind")
	if reqKind == "" && toolCall != nil {
		reqKind = extractStringField(toolCall, "kind")
	}
	if reqKind == "" {
		reqKind = extractStringField(params, "permissionType")
	}
	if reqKind == "" {
		reqKind = "unknown"
	}

	warning := extractSecurityWarning(params)
	if warning == "" && toolCall != nil {
		warning = extractSecurityWarning(toolCall)
	}
	if warning != "" {
		warning, _ = RedactSecrets(warning, envSecrets)
	}

	var opts []PermissionOption
	if rawOpts, ok := params["options"].([]any); ok {
		for _, item := range rawOpts {
			om, ok := item.(map[string]any)
			if !ok {
				continue
			}
			optID := extractStringField(om, "optionId")
			if optID == "" {
				optID = extractStringField(om, "id")
			}
			if optID == "" {
				continue
			}
			label := extractStringField(om, "name")
			if label == "" {
				label = extractStringField(om, "label")
			}
			opts = append(opts, PermissionOption{
				OptionID: optID,
				Label:    label,
				Kind:     extractStringField(om, "kind"),
			})
		}
	}

	sanitizedParamsBytes, _ := json.Marshal(params)
	redactedCtx, _ := RedactSecrets(string(sanitizedParamsBytes), envSecrets)

	// Double-check no unredacted secret remains.
	if len(isolation.ScanForSecrets(redactedCtx, envSecrets)) > 0 {
		redactedCtx = "{}"
	}

	return ACPPermissionRequest{
		RPCID:           rpcID,
		ToolCallID:      toolCallID,
		RequestKind:     reqKind,
		SecurityWarning: warning,
		Options:         opts,
		RedactedContext: redactedCtx,
	}
}

func extractSecurityWarning(m map[string]any) string {
	meta, ok := m["_meta"].(map[string]any)
	if !ok {
		return ""
	}
	w, _ := meta["agy.security.warning"].(string)
	return w
}

func extractStringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}
