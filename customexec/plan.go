// Package customexec defines the canonical input/default/template resolution used
// by custom command and script tools and by the guard that approves them.
package customexec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// GuardBindingField is injected by the pre-tool hook and consumed by the custom
// executor. The guard overwrites model-supplied values before process execution.
const GuardBindingField = "_artex_guard_binding"

// GuardBinding binds runtime dispatch to the exact custom-tool row and effective
// process plan inspected by policy. Command is the exact rendered command for a
// command tool and the complete interpreter/code/input description for a script.
type GuardBinding struct {
	Tool        string `json:"tool"`
	Kind        string `json:"kind"`
	Revision    string `json:"revision"`
	InputDigest string `json:"input_digest"`
	Command     string `json:"command,omitempty"`
	Interpreter string `json:"interpreter,omitempty"`
}

// WithGuardBindingProperty makes the internal binding valid even when a custom
// tool schema rejects additional properties. It is not required from the model.
func WithGuardBindingProperty(schema map[string]any) map[string]any {
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	// Custom tools always consume an object. Make that contract explicit even
	// when an existing schema declared properties but omitted its top-level type.
	schema["type"] = "object"
	properties, _ := schema["properties"].(map[string]any)
	if properties == nil {
		properties = map[string]any{}
		schema["properties"] = properties
	}
	properties[GuardBindingField] = map[string]any{
		"type": "string", "readOnly": true,
	}
	return schema
}

// InjectGuardBinding writes the assessed plan into an object input. Encoding the
// object as a string keeps the internal schema surface narrow and prevents nested
// model properties from being interpreted as ordinary tool parameters.
func InjectGuardBinding(input json.RawMessage, binding GuardBinding) (json.RawMessage, error) {
	if binding.Tool == "" || binding.Kind == "" || binding.Revision == "" || binding.InputDigest == "" {
		return nil, errors.New("custom tool guard binding is incomplete")
	}
	params := map[string]json.RawMessage{}
	if len(input) > 0 {
		if err := json.Unmarshal(input, &params); err != nil {
			return nil, fmt.Errorf("decode custom tool input: %w", err)
		}
	}
	if params == nil {
		return nil, errors.New("custom tool input must be an object")
	}
	encodedBinding, err := json.Marshal(binding)
	if err != nil {
		return nil, fmt.Errorf("encode custom tool guard binding: %w", err)
	}
	encodedString, _ := json.Marshal(string(encodedBinding))
	params[GuardBindingField] = encodedString
	out, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("encode guarded custom tool input: %w", err)
	}
	return out, nil
}

// ConsumeGuardBinding removes and returns the internal execution binding.
func ConsumeGuardBinding(input json.RawMessage) (json.RawMessage, GuardBinding, error) {
	params := map[string]json.RawMessage{}
	if len(input) > 0 {
		if err := json.Unmarshal(input, &params); err != nil {
			return nil, GuardBinding{}, fmt.Errorf("decode guarded custom tool input: %w", err)
		}
	}
	if params == nil {
		return nil, GuardBinding{}, errors.New("guarded custom tool input must be an object")
	}
	var binding GuardBinding
	raw, ok := params[GuardBindingField]
	if !ok {
		return nil, GuardBinding{}, errors.New("missing custom tool guard binding")
	}
	var encoded string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, GuardBinding{}, errors.New("invalid custom tool guard binding")
	}
	if err := json.Unmarshal([]byte(encoded), &binding); err != nil {
		return nil, GuardBinding{}, errors.New("invalid custom tool guard binding")
	}
	delete(params, GuardBindingField)
	out, err := json.Marshal(params)
	if err != nil {
		return nil, GuardBinding{}, fmt.Errorf("encode custom tool input: %w", err)
	}
	return out, binding, nil
}

// HasGuardBinding reports whether input carries the internal binding field.
func HasGuardBinding(input json.RawMessage) bool {
	var params map[string]json.RawMessage
	return json.Unmarshal(input, &params) == nil && params[GuardBindingField] != nil
}

// InputDigest hashes a canonical JSON representation so insignificant object-key
// ordering cannot create policy/runtime drift.
func InputDigest(input json.RawMessage) string {
	canonical := []byte(input)
	var value any
	decoder := json.NewDecoder(bytes.NewReader(input))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		if encoded, err := json.Marshal(value); err == nil {
			canonical = encoded
		}
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// ProcessPlan is the exact process-bearing action derived from a custom tool call.
// PolicyInput has the Bash-compatible shape consumed by risk/intercept policy.
type ProcessPlan struct {
	ResolvedInput json.RawMessage
	Params        map[string]any
	Command       string
	Interpreter   string
	PolicyInput   json.RawMessage
}

// ResolveProcessPlan applies schema defaults and resolves the executable surface
// for a custom command or script tool. For scripts, interpreter must be the exact
// executable runtime will use.
func ResolveProcessPlan(tool, kind string, execRaw, schemaRaw, input json.RawMessage, interpreter ...string) (ProcessPlan, error) {
	var schema map[string]any
	if len(schemaRaw) > 0 {
		if err := json.Unmarshal(schemaRaw, &schema); err != nil {
			return ProcessPlan{}, fmt.Errorf("decode tool schema: %w", err)
		}
	}
	resolved, err := resolveObjectInput(input, schema)
	if err != nil {
		return ProcessPlan{}, err
	}
	params := map[string]any{}
	if len(resolved) > 0 {
		decoder := json.NewDecoder(bytes.NewReader(resolved))
		decoder.UseNumber()
		if err := decoder.Decode(&params); err != nil {
			return ProcessPlan{}, fmt.Errorf("decode tool input: %w", err)
		}
	}
	if params == nil {
		params = map[string]any{}
	}

	var spec struct {
		Command   string `json:"command"`
		Code      string `json:"code"`
		TimeoutMs int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(execRaw, &spec); err != nil {
		return ProcessPlan{}, fmt.Errorf("decode %s execution spec: %w", kind, err)
	}
	var command, interp string
	switch kind {
	case "command":
		if strings.TrimSpace(spec.Command) == "" {
			return ProcessPlan{}, errors.New("command is empty")
		}
		command = RenderTemplate(spec.Command, params, ShellQuote)
	case "script":
		if strings.TrimSpace(spec.Code) == "" {
			return ProcessPlan{}, errors.New("script code is empty")
		}
		if len(interpreter) > 0 {
			interp = strings.TrimSpace(interpreter[0])
		}
		if interp == "" {
			return ProcessPlan{}, errors.New("script interpreter is unavailable")
		}
		// This is a complete, stable representation of the process-bearing script
		// plan: interpreter, exact source and exact default-expanded JSON stdin.
		// Runtime uses these same values, although it materializes source in a
		// temporary file instead of invoking -c.
		command = ShellQuote(interp) + " -c " + ShellQuote(spec.Code) +
			" <stdin-json " + ShellQuote(string(resolved))
	default:
		return ProcessPlan{}, fmt.Errorf("custom tool kind %q does not execute a process", kind)
	}
	policyInput, err := json.Marshal(map[string]any{
		"command":     command,
		"kind":        kind,
		"tool":        tool,
		"interpreter": interp,
		"tool_input":  json.RawMessage(resolved),
		"timeout_ms":  spec.TimeoutMs,
	})
	if err != nil {
		return ProcessPlan{}, fmt.Errorf("encode policy input: %w", err)
	}
	return ProcessPlan{ResolvedInput: resolved, Params: params, Command: command, Interpreter: interp, PolicyInput: policyInput}, nil
}

// BindingFor returns the runtime binding for a resolved process plan.
func BindingFor(tool, kind, revision string, plan ProcessPlan) GuardBinding {
	return GuardBinding{
		Tool: tool, Kind: kind, Revision: revision,
		InputDigest: InputDigest(plan.ResolvedInput),
		Command:     plan.Command, Interpreter: plan.Interpreter,
	}
}

// PolicyInputForBinding decorates the human-review/audit surface with the same
// revision and canonical input digest that runtime validates before execution.
func PolicyInputForBinding(plan ProcessPlan, binding GuardBinding) (json.RawMessage, error) {
	var input map[string]any
	decoder := json.NewDecoder(bytes.NewReader(plan.PolicyInput))
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil || input == nil {
		if err == nil {
			err = errors.New("policy input is not an object")
		}
		return nil, fmt.Errorf("decode policy input: %w", err)
	}
	input["revision"] = binding.Revision
	input["input_digest"] = binding.InputDigest
	out, err := json.Marshal(input)
	if err != nil {
		return nil, fmt.Errorf("encode bound policy input: %w", err)
	}
	return out, nil
}

// ApplyScalarDefaults fills scalar JSON-Schema defaults for omitted, null, or
// empty-string fields. It deliberately leaves arrays and objects untouched.
func ApplyScalarDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in
		}
	}
	changed := false
	for key, defaultValue := range defs {
		if current, ok := m[key]; !ok || isEmptyJSON(current) {
			m[key] = defaultValue
			changed = true
		}
	}
	if !changed {
		return in
	}
	out, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return out
}

func resolveObjectInput(in json.RawMessage, schema map[string]any) (json.RawMessage, error) {
	if len(bytes.TrimSpace(in)) == 0 {
		in = json.RawMessage(`{}`)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(in, &object); err != nil {
		return nil, fmt.Errorf("decode tool input: %w", err)
	}
	if object == nil {
		return nil, errors.New("tool input must be a JSON object")
	}
	resolved := ApplyScalarDefaults(in, schema)
	var value any
	decoder := json.NewDecoder(bytes.NewReader(resolved))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("decode resolved tool input: %w", err)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode resolved tool input: %w", err)
	}
	return canonical, nil
}

func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		prop, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		value, ok := prop["default"]
		if !ok || value == nil {
			continue
		}
		switch prop["type"] {
		case "string", "integer", "number", "boolean":
			if encoded, err := json.Marshal(value); err == nil {
				out[name] = encoded
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	value := string(raw)
	return value == "null" || value == `""`
}

var placeholderPattern = regexp.MustCompile(`\{([^{}\r\n]+)\}`)

// RenderTemplate performs deterministic, single-pass substitution over the
// original template. Replacement bytes are never scanned for more placeholders.
func RenderTemplate(tmpl string, params map[string]any, quote func(string) string) string {
	return placeholderPattern.ReplaceAllStringFunc(tmpl, func(placeholder string) string {
		key := placeholder[1 : len(placeholder)-1]
		value, ok := params[key]
		if !ok {
			return placeholder
		}
		return quote(ValueString(value))
	})
}

// ShellQuote single-quotes one value for safe interpolation into a shell command.
func ShellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// ValueString renders scalars directly and arrays/objects as compact JSON.
func ValueString(value any) string {
	if scalar, ok := ScalarString(value); ok {
		return scalar
	}
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

// ScalarString reports a stable string representation for JSON scalar values.
func ScalarString(value any) (string, bool) {
	switch typed := value.(type) {
	case string:
		return typed, true
	case bool:
		return fmt.Sprintf("%t", typed), true
	case float64:
		if typed == float64(int64(typed)) {
			return fmt.Sprintf("%d", int64(typed)), true
		}
		return fmt.Sprintf("%g", typed), true
	case json.Number:
		return typed.String(), true
	case nil:
		return "", true
	default:
		return "", false
	}
}
