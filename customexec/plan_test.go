package customexec

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResolveProcessPlanAppliesDefaultsAndRendersExactCommand(t *testing.T) {
	plan, err := ResolveProcessPlan(
		"probe", "command",
		json.RawMessage(`{"command":"printf {target}"}`),
		json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","default":"safe value"}}}`),
		json.RawMessage(`{}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Command != "printf 'safe value'" {
		t.Fatalf("command=%q", plan.Command)
	}
	if !strings.Contains(string(plan.PolicyInput), `"command":"printf 'safe value'"`) {
		t.Fatalf("policy input=%s", plan.PolicyInput)
	}
	var params map[string]any
	if err := json.Unmarshal(plan.ResolvedInput, &params); err != nil {
		t.Fatal(err)
	}
	if params["target"] != "safe value" {
		t.Fatalf("resolved input=%s", plan.ResolvedInput)
	}
}

func TestRenderTemplateDoesNotRescanReplacementPlaceholders(t *testing.T) {
	got := RenderTemplate("printf %s {a}", map[string]any{
		"a": "{b}",
		"b": "$(touch should-not-run)",
	}, ShellQuote)
	if got != "printf %s '{b}'" {
		t.Fatalf("rendered command=%q", got)
	}
}

func TestResolveProcessPlanRejectsNonObjectInput(t *testing.T) {
	_, err := ResolveProcessPlan(
		"probe", "command",
		json.RawMessage(`{"command":"printf ok"}`),
		json.RawMessage(`{"properties":{"arg":{"type":"string"}}}`),
		json.RawMessage(`null`),
	)
	if err == nil || !strings.Contains(err.Error(), "JSON object") {
		t.Fatalf("error=%v, want object rejection", err)
	}
}

func TestScriptPlanCanonicalizesInputAndPreservesLargeInteger(t *testing.T) {
	execRaw := json.RawMessage(`{"code":"import sys; print(sys.stdin.read())"}`)
	schema := json.RawMessage(`{"type":"object","properties":{"z":{"type":"integer"},"a":{"type":"integer"},"n":{"type":"integer"}}}`)
	first, err := ResolveProcessPlan("probe", "script", execRaw, schema, json.RawMessage(`{"z":1,"n":9007199254740993,"a":2}`), "/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ResolveProcessPlan("probe", "script", execRaw, schema, first.ResolvedInput, "/usr/bin/python3")
	if err != nil {
		t.Fatal(err)
	}
	if first.Command != second.Command || string(first.ResolvedInput) != `{"a":2,"n":9007199254740993,"z":1}` {
		t.Fatalf("first=%q second=%q input=%s", first.Command, second.Command, first.ResolvedInput)
	}
	if got, ok := first.Params["n"].(json.Number); !ok || got.String() != "9007199254740993" {
		t.Fatalf("large integer=%T %v", first.Params["n"], first.Params["n"])
	}
}

func TestPolicyInputIncludesBindingIdentity(t *testing.T) {
	plan, err := ResolveProcessPlan(
		"probe", "command", json.RawMessage(`{"command":"printf {arg}"}`),
		json.RawMessage(`{"type":"object","properties":{"arg":{"type":"string"}}}`),
		json.RawMessage(`{"arg":"x"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	binding := BindingFor("probe", "command", "revision-7", plan)
	input, err := PolicyInputForBinding(plan, binding)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(input), `"revision":"revision-7"`) || !strings.Contains(string(input), binding.InputDigest) {
		t.Fatalf("policy input=%s", input)
	}
}

func TestGuardBindingRoundTripAndOverwrite(t *testing.T) {
	plan, err := ResolveProcessPlan(
		"probe", "command",
		json.RawMessage(`{"command":"printf {arg}"}`),
		json.RawMessage(`{"type":"object","properties":{"arg":{"type":"string"}}}`),
		json.RawMessage(`{"arg":"x"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	binding := BindingFor("probe", "command", "real", plan)
	guarded, err := InjectGuardBinding(
		json.RawMessage(`{"arg":"x","_artex_guard_binding":"forged"}`),
		binding,
	)
	if err != nil {
		t.Fatal(err)
	}
	clean, got, err := ConsumeGuardBinding(guarded)
	if err != nil {
		t.Fatal(err)
	}
	if got != binding {
		t.Fatalf("binding=%+v want %+v", got, binding)
	}
	if strings.Contains(string(clean), GuardBindingField) || !strings.Contains(string(clean), `"arg":"x"`) {
		t.Fatalf("clean input=%s", clean)
	}
}

func TestWithGuardBindingPropertyPreservesStrictSchema(t *testing.T) {
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           map[string]any{"arg": map[string]any{"type": "string"}},
	}
	got := WithGuardBindingProperty(schema)
	props := got["properties"].(map[string]any)
	if props[GuardBindingField] == nil || got["additionalProperties"] != false {
		t.Fatalf("schema=%v", got)
	}
}
