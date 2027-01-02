package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const toolsFlagKey = "ext.browser.tools.enabled"

func (m *Module) toolsEnabled() bool {
	getenv := m.getenv()
	if v := envLookup(getenv, "ARTEX_EXT_BROWSER_TOOLS_ENABLED"); v != "" {
		return parseBoolEnv(v)
	}
	if m.deps.Settings != nil {
		if v, ok, err := m.deps.Settings.GetSetting(toolsFlagKey); err == nil && ok {
			return parseBoolEnv(v)
		}
	}
	if getenv != nil {
		if v := envLookup(getenv, "ARTEX_EXT_BROWSER_ENABLED"); v != "" {
			return parseBoolEnv(v)
		}
	}
	return false
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func toolDefinitions() []mcpTool {
	sessionID := map[string]any{"type": "string", "description": "Browser session id returned by browser_create_session"}
	return []mcpTool{
		{
			Name:        "browser_create_session",
			Description: "Launch an isolated headless browser session using a profile and optionally navigate to a URL.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"profile":         map[string]any{"type": "string", "description": "Profile name (default: built-in default profile)"},
					"profile_id":      map[string]any{"type": "number", "description": "Profile id (overrides profile name)"},
					"task_id":         map[string]any{"type": "string", "description": "Task id for per-task isolation and traffic labels"},
					"intent_id":       map[string]any{"type": "string", "description": "Intent id for traffic labels"},
					"url":             map[string]any{"type": "string", "description": "Optional URL to navigate after launch"},
					"timeout_seconds": map[string]any{"type": "number", "description": "Hard session lifetime in seconds"},
				},
			},
		},
		{
			Name:        "browser_navigate",
			Description: "Navigate an open browser session to a URL and wait for readyState.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": sessionID,
					"url":        map[string]any{"type": "string"},
				},
				"required": []string{"session_id", "url"},
			},
		},
		{
			Name:        "browser_snapshot",
			Description: "Return the current URL, title, visible text and HTML of a browser session.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": sessionID,
				},
				"required": []string{"session_id"},
			},
		},
		{
			Name:        "browser_evaluate",
			Description: "Evaluate a JavaScript expression in a browser session and return its JSON value.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": sessionID,
					"expression": map[string]any{"type": "string"},
				},
				"required": []string{"session_id", "expression"},
			},
		},
		{
			Name:        "browser_screenshot",
			Description: "Capture the current viewport as a base64-encoded PNG screenshot.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": sessionID,
				},
				"required": []string{"session_id"},
			},
		},
		{
			Name:        "browser_close",
			Description: "Close a browser session and clean up its isolated profile directory.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": sessionID,
				},
				"required": []string{"session_id"},
			},
		},
	}
}

func (m *Module) handleTools(w http.ResponseWriter, r *http.Request) {
	if !m.toolsEnabled() {
		writeErr(w, http.StatusForbidden, "browser tools disabled (enable ext.browser.tools.enabled)")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tools":        toolDefinitions(),
		"mcp_endpoint": "/api/ext/browser/mcp",
	})
}

type mcpRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *mcpError `json:"error,omitempty"`
}

func (m *Module) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !m.toolsEnabled() {
		writeErr(w, http.StatusForbidden, "browser MCP tools disabled (enable ext.browser.tools.enabled)")
		return
	}
	var req mcpRequest
	if decodeJSONBody(w, r, &req, 2<<20) == nil {
		return
	}
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}
	resp := mcpResponse{JSONRPC: "2.0", ID: req.ID}
	if req.ID == nil {
		// JSON-RPC notification: acknowledge with 202 and no body.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "artex-browser", "version": "1.0.0"},
		}
	case "notifications/initialized":
		resp.Result = map[string]any{}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": toolDefinitions()}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			resp.Error = &mcpError{Code: -32602, Message: "bad params: " + err.Error()}
			break
		}
		result, err := m.callTool(r.Context(), params.Name, params.Arguments)
		if err != nil {
			resp.Result = map[string]any{
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
				"isError": true,
			}
			break
		}
		b, _ := json.Marshal(result)
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": string(b)}},
			"isError": false,
		}
	default:
		resp.Error = &mcpError{Code: -32601, Message: "method not found: " + req.Method}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (m *Module) callTool(ctx context.Context, name string, args map[string]any) (any, error) {
	mgr, ok := m.manager()
	if !ok {
		return nil, fmt.Errorf("browser module not initialized")
	}
	switch name {
	case "browser_create_session":
		req := CreateSessionRequest{
			Profile:        stringArg(args, "profile"),
			ProfileID:      int64(intArg(args, "profile_id")),
			TaskID:         stringArg(args, "task_id"),
			IntentID:       stringArg(args, "intent_id"),
			URL:            stringArg(args, "url"),
			TimeoutSeconds: int(intArg(args, "timeout_seconds")),
		}
		s, err := mgr.CreateSession(ctx, req)
		if err != nil {
			return nil, err
		}
		return s.Info(), nil
	case "browser_navigate":
		s, err := m.sessionByID(stringArg(args, "session_id"))
		if err != nil {
			return nil, err
		}
		return s.Navigate(ctx, stringArg(args, "url"))
	case "browser_snapshot":
		s, err := m.sessionByID(stringArg(args, "session_id"))
		if err != nil {
			return nil, err
		}
		return s.Snapshot(ctx)
	case "browser_evaluate":
		s, err := m.sessionByID(stringArg(args, "session_id"))
		if err != nil {
			return nil, err
		}
		v, err := s.Evaluate(ctx, stringArg(args, "expression"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"value": v}, nil
	case "browser_screenshot":
		s, err := m.sessionByID(stringArg(args, "session_id"))
		if err != nil {
			return nil, err
		}
		data, err := s.Screenshot(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"format": "png", "encoding": "base64",
			"data": base64.StdEncoding.EncodeToString(data), "bytes": len(data),
		}, nil
	case "browser_close":
		id := stringArg(args, "session_id")
		if err := mgr.CloseSession(id); err != nil {
			return nil, err
		}
		return map[string]any{"closed": true, "id": id}, nil
	default:
		return nil, fmt.Errorf("unknown tool %q", name)
	}
}

func (m *Module) sessionByID(id string) (*Session, error) {
	mgr, ok := m.manager()
	if !ok {
		return nil, fmt.Errorf("browser module not initialized")
	}
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	s, ok := mgr.GetSession(id)
	if !ok {
		return nil, fmt.Errorf("session not found: %s", id)
	}
	return s, nil
}

func stringArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	switch v := args[key].(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	default:
		return ""
	}
}

func intArg(args map[string]any, key string) int {
	if args == nil {
		return 0
	}
	switch v := args[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(v))
		return n
	default:
		return 0
	}
}
