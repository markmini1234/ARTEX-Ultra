package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/customexec"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// toolCatalog is the authoritative source for custom-tool capabilities. Custom
// tools are model-visible under arbitrary names, so name-based policy alone cannot
// tell whether a call ultimately starts a process.
type toolCatalog interface {
	GetTool(key string) (*db.Tool, error)
}

// agentToolCatalog resolves the same filtered view used to build one agent's
// callable registry. Production catalogs implement this; small unit fakes may use
// the unfiltered GetTool fallback.
type agentToolCatalog interface {
	GetToolForAgent(key, agentKey string) (*db.Tool, error)
}

type scriptInterpreterCatalog interface {
	PythonInterpreter() (string, error)
}

// effectiveToolCall describes the leaf operation hidden behind aliases or Norma's
// ExecuteExtraTool deferred dispatcher. PolicyName/Input are the equivalent policy
// surface. ResolvedInput remains the exact outer input runtime must consume; for a
// deferred call it contains the original fixed tool_name plus guarded inner params.
type effectiveToolCall struct {
	OuterName       string
	Name            string
	Input           []byte
	PolicyName      string
	PolicyInput     []byte
	ResolvedInput   []byte
	Kind            string
	CatalogKnown    bool
	ExecutesProcess bool
	UntrustedFetch  bool
}

func canonicalToolName(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "bash":
		return "Bash"
	case "webfetch", "web_fetch":
		return "WebFetch"
	case "shell_open":
		return "shell_open"
	case "shell_send":
		return "shell_send"
	case "monitor":
		return "Monitor"
	case "executeextratool", "execute_extra_tool":
		return actool.ExecuteExtraToolName
	default:
		return strings.TrimSpace(name)
	}
}

func (g *Guard) resolveToolCall(ctx context.Context, name string, input []byte) (effectiveToolCall, error) {
	return g.resolveToolCallDepth(ctx, name, input, 0)
}

func (g *Guard) resolveToolCallDepth(ctx context.Context, name string, input []byte, depth int) (effectiveToolCall, error) {
	if depth > 4 {
		return effectiveToolCall{}, errors.New("deferred tool nesting exceeds policy limit")
	}
	original := strings.TrimSpace(name)
	call := effectiveToolCall{
		OuterName: original, Name: original, Input: input,
		PolicyName: original, PolicyInput: input, ResolvedInput: input,
	}

	// Resolve exact callable custom rows before built-in alias normalization. The
	// production catalog applies the same enabled/agent/shell filters as ToolResolve,
	// so a foreign or hint-only row cannot shadow a built-in alias in policy only.
	if g.toolCatalog != nil {
		var row *db.Tool
		var err error
		if scoped, ok := g.toolCatalog.(agentToolCatalog); ok {
			row, err = scoped.GetToolForAgent(original, agentKeyFromContext(ctx))
		} else {
			row, err = g.toolCatalog.GetTool(original)
		}
		if err != nil {
			return call, fmt.Errorf("look up tool %q: %w", original, err)
		}
		if row != nil && !row.System {
			return g.resolveCustomTool(call, row)
		}
	}

	canonical := canonicalToolName(original)
	call.Name, call.PolicyName = canonical, canonical
	if canonical == actool.ExecuteExtraToolName {
		var args struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(input, &args); err != nil {
			return call, fmt.Errorf("decode deferred tool call: %w", err)
		}
		if strings.TrimSpace(args.ToolName) == "" {
			return call, errors.New("deferred tool call is missing tool_name")
		}
		params := []byte(args.Params)
		if len(params) == 0 {
			params = []byte(`{}`)
		}
		inner, err := g.resolveToolCallDepth(ctx, args.ToolName, params, depth+1)
		if err != nil {
			return call, err
		}
		// The hook runs only around the outer wrapper. Preserve that envelope and
		// replace only params with the exact guarded inner input. Flattening the leaf
		// would let Norma reinterpret attacker-controlled inner keys as a new wrapper.
		envelope, err := json.Marshal(map[string]any{
			"tool_name": args.ToolName,
			"params":    json.RawMessage(inner.ResolvedInput),
		})
		if err != nil {
			return call, fmt.Errorf("encode guarded deferred tool call: %w", err)
		}
		inner.OuterName = original
		inner.ResolvedInput = envelope
		return inner, nil
	}

	switch canonical {
	case "Bash", "Monitor", "shell_open", "shell_send":
		call.ExecutesProcess = true
	case "WebFetch":
		call.UntrustedFetch = true
	}
	return call, nil
}

func (g *Guard) resolveCustomTool(call effectiveToolCall, row *db.Tool) (effectiveToolCall, error) {
	call.Name = row.Key
	call.PolicyName = row.Key
	call.Kind = row.Kind
	call.CatalogKnown = true
	if !row.Enabled {
		return call, fmt.Errorf("custom tool %q is disabled", row.Key)
	}
	if row.Kind != "command" && row.Kind != "script" {
		if row.Kind == "http" {
			call.UntrustedFetch = true
		}
		return call, nil
	}
	var interpreter string
	if row.Kind == "script" {
		provider, ok := g.toolCatalog.(scriptInterpreterCatalog)
		if !ok {
			return call, errors.New("script interpreter cannot be bound to policy")
		}
		var err error
		interpreter, err = provider.PythonInterpreter()
		if err != nil || strings.TrimSpace(interpreter) == "" {
			if err == nil {
				err = errors.New("script interpreter is unavailable")
			}
			return call, err
		}
	}
	plan, err := customexec.ResolveProcessPlan(row.Key, row.Kind, row.Exec, row.Schema, call.Input, interpreter)
	if err != nil {
		return call, fmt.Errorf("resolve %s tool %q execution plan: %w", row.Kind, row.Key, err)
	}
	call.ExecutesProcess = true
	call.PolicyName = "Bash"
	binding := customexec.BindingFor(row.Key, row.Kind, row.Revision, plan)
	call.PolicyInput, err = customexec.PolicyInputForBinding(plan, binding)
	if err != nil {
		return call, fmt.Errorf("bind custom tool %q policy input: %w", row.Key, err)
	}
	call.ResolvedInput, err = customexec.InjectGuardBinding(
		plan.ResolvedInput,
		binding,
	)
	if err != nil {
		return call, fmt.Errorf("bind custom tool %q execution plan: %w", row.Key, err)
	}
	return call, nil
}

// isStaticWebFetchName is used for conservative post-hook recovery when catalog
// lookup fails after a call already passed the pre-hook.
func isStaticWebFetchName(name string) bool {
	return canonicalToolName(name) == "WebFetch"
}
