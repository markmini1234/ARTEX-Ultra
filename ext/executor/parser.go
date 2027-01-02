package executor

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

// SubmitPayload is the structured submit protocol. A harness emits either a
// single JSON document with these fields or JSONL lines:
//
//	{"type":"submit","facts":[...],"intents":[...],"findings":[...]}
//	{"type":"fact","title":"...","content":"..."}
//	{"type":"intent","title":"..."}
//	{"type":"finding","title":"...","severity":"high"}
//
// The same payload can be POSTed to /api/ext/executor/submit by a harness.
type SubmitPayload struct {
	SessionID string    `json:"session_id,omitempty"`
	Summary   string    `json:"summary,omitempty"`
	Facts     []Fact    `json:"facts,omitempty"`
	Intents   []Intent  `json:"intents,omitempty"`
	Findings  []Finding `json:"findings,omitempty"`
}

// ParsedOutput is the result of decoding harness stdout.
type ParsedOutput struct {
	SessionID  string
	Summary    string
	Facts      []Fact
	Intents    []Intent
	Findings   []Finding
	Transcript []Message
}

func stringVal(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case string:
				if x != "" {
					return x
				}
			case json.Number:
				return x.String()
			case bool:
				if x {
					return "true"
				}
				return "false"
			}
		}
	}
	return ""
}

func intVal(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch x := v.(type) {
			case float64:
				return int(x)
			case int:
				return x
			case json.Number:
				if n, err := x.Int64(); err == nil {
					return int(n)
				}
			}
		}
	}
	return 0
}

func floatVal(m map[string]any, keys ...string) float64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if f, ok := v.(float64); ok {
				return f
			}
		}
	}
	return 0
}

func dataVal(m map[string]any) map[string]any {
	for _, k := range []string{"data", "metadata", "meta"} {
		if v, ok := m[k]; ok {
			if mm, ok := v.(map[string]any); ok {
				return mm
			}
		}
	}
	return nil
}

func decodeFact(v any) (Fact, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		if s, ok := v.(string); ok && s != "" {
			return Fact{Content: s}, true
		}
		return Fact{}, false
	}
	return Fact{
		Kind:       stringVal(m, "kind", "type", "category"),
		Title:      stringVal(m, "title", "name", "summary"),
		Content:    stringVal(m, "content", "text", "body", "description", "value"),
		Source:     stringVal(m, "source", "origin"),
		Confidence: floatVal(m, "confidence", "score"),
		Data:       dataVal(m),
	}, true
}

func decodeIntent(v any) (Intent, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		if s, ok := v.(string); ok && s != "" {
			return Intent{Title: s, Description: s}, true
		}
		return Intent{}, false
	}
	return Intent{
		Title:       stringVal(m, "title", "name", "summary"),
		Description: stringVal(m, "description", "text", "content", "detail"),
		Target:      stringVal(m, "target", "host", "url"),
		VulnClass:   stringVal(m, "vuln_class", "class", "weakness"),
		Priority:    intVal(m, "priority", "prio"),
		ParentID:    stringVal(m, "parent_id", "parent"),
		Data:        dataVal(m),
	}, true
}

func decodeFinding(v any) (Finding, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		if s, ok := v.(string); ok && s != "" {
			return Finding{Title: s, Description: s}, true
		}
		return Finding{}, false
	}
	return Finding{
		Title:       stringVal(m, "title", "name", "summary"),
		Description: stringVal(m, "description", "text", "content", "detail"),
		Severity:    stringVal(m, "severity", "risk", "level"),
		Target:      stringVal(m, "target", "host", "url"),
		Endpoint:    stringVal(m, "endpoint", "path", "route"),
		Evidence:    stringVal(m, "evidence", "proof"),
		Repro:       stringVal(m, "repro", "reproduction", "steps"),
		Data:        dataVal(m),
	}, true
}

func appendStructured(out *ParsedOutput, m map[string]any) {
	for _, raw := range asSlice(m["facts"]) {
		if f, ok := decodeFact(raw); ok {
			out.Facts = append(out.Facts, f)
		}
	}
	for _, raw := range asSlice(m["intents"]) {
		if in, ok := decodeIntent(raw); ok {
			out.Intents = append(out.Intents, in)
		}
	}
	for _, raw := range asSlice(m["findings"]) {
		if f, ok := decodeFinding(raw); ok {
			out.Findings = append(out.Findings, f)
		}
	}
	if s := stringVal(m, "summary"); s != "" && out.Summary == "" {
		out.Summary = s
	}
}

func asSlice(v any) []any {
	if v == nil {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{v}
}

func extractContent(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		var b strings.Builder
		for _, item := range x {
			part := extractContent(item)
			if part == "" {
				continue
			}
			if b.Len() > 0 {
				b.WriteString("\n")
			}
			b.WriteString(part)
		}
		return b.String()
	case map[string]any:
		if t := stringVal(x, "text", "content", "thinking", "output", "result"); t != "" {
			return t
		}
		if name := stringVal(x, "name", "tool"); name != "" {
			if input, ok := x["input"]; ok {
				b, _ := json.Marshal(input)
				return name + " " + string(b)
			}
			return name
		}
		if msg, ok := x["message"]; ok {
			return extractContent(msg)
		}
	}
	return ""
}

func processObject(obj map[string]any, out *ParsedOutput) {
	if obj == nil {
		return
	}
	if sid := stringVal(obj, "session_id", "sessionId"); sid != "" && out.SessionID == "" {
		out.SessionID = sid
	}
	typ := strings.ToLower(stringVal(obj, "type", "kind", "event"))

	// Structured submit payloads: submit/final/result or any object carrying
	// facts/intents/findings arrays.
	_, hasFacts := obj["facts"]
	_, hasIntents := obj["intents"]
	_, hasFindings := obj["findings"]
	structuredType := typ == "submit" || typ == "submission" || typ == "artex.submit" ||
		typ == "result" || typ == "final" || typ == "structured_output" || typ == ""
	if typ == "submit" || typ == "submission" || typ == "artex.submit" {
		appendStructured(out, obj)
		if data, ok := obj["data"].(map[string]any); ok {
			appendStructured(out, data)
		}
		return
	}
	if (hasFacts || hasIntents || hasFindings) && structuredType {
		appendStructured(out, obj)
		return
	}
	switch typ {
	case "fact":
		if f, ok := decodeFact(obj); ok {
			out.Facts = append(out.Facts, f)
		}
		return
	case "intent":
		if in, ok := decodeIntent(obj); ok {
			out.Intents = append(out.Intents, in)
		}
		return
	case "finding":
		if f, ok := decodeFinding(obj); ok {
			out.Findings = append(out.Findings, f)
		}
		return
	}

	// Transcript-style events.
	switch typ {
	case "assistant", "user", "system", "message", "text", "tool_use", "tool_result", "error", "result", "final":
		content := ""
		role := stringVal(obj, "role")
		if msg, ok := obj["message"].(map[string]any); ok {
			if content == "" {
				content = extractContent(msg["content"])
			}
			if role == "" {
				role = stringVal(msg, "role")
			}
		}
		if content == "" {
			content = extractContent(obj["content"])
		}
		if content == "" {
			content = extractContent(obj["result"])
		}
		if content == "" {
			content = extractContent(obj["text"])
		}
		if content == "" {
			content = extractContent(obj)
		}
		if typ == "result" || typ == "final" {
			if s := stringVal(obj, "result"); s != "" && out.Summary == "" {
				out.Summary = s
			}
		}
		if role == "" {
			role = typ
		}
		if content != "" {
			out.Transcript = append(out.Transcript, Message{Role: role, Kind: typ, Content: content})
		}
		return
	}
	// Unknown but content-bearing event still goes into the transcript.
	if c := extractContent(obj); c != "" {
		role := stringVal(obj, "role")
		if role == "" {
			role = "system"
		}
		out.Transcript = append(out.Transcript, Message{Role: role, Kind: typ, Content: c})
	}
}

func processValue(v any, out *ParsedOutput) {
	switch x := v.(type) {
	case map[string]any:
		processObject(x, out)
	case []any:
		for _, item := range x {
			processValue(item, out)
		}
	}
}

// ParseOutput decodes harness stdout: either one JSON document (object/array)
// or JSONL, with plain-text lines captured as transcript fallback.
func ParseOutput(data []byte) ParsedOutput {
	var out ParsedOutput
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return out
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var whole any
	if err := dec.Decode(&whole); err == nil {
		// A single JSON document: no trailing JSON tokens (JSONL has more).
		var extra any
		if err := dec.Decode(&extra); err == io.EOF {
			processValue(whole, &out)
			return out
		}
	}
	out = ParsedOutput{}
	lines := bytes.Split(data, []byte("\n"))
	for _, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		ld := json.NewDecoder(bytes.NewReader(line))
		ld.UseNumber()
		var obj any
		if err := ld.Decode(&obj); err == nil {
			processValue(obj, &out)
			continue
		}
		out.Transcript = append(out.Transcript, Message{Role: "raw", Kind: "text", Content: string(line)})
	}
	return out
}

// DecodeSubmit parses one structured submit body (used by the internal submit
// endpoint as well as by parsers).
func DecodeSubmit(data []byte) (SubmitPayload, error) {
	var p SubmitPayload
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return p, err
	}
	var out ParsedOutput
	processObject(m, &out)
	p.SessionID = out.SessionID
	p.Summary = out.Summary
	p.Facts = out.Facts
	p.Intents = out.Intents
	p.Findings = out.Findings
	if p.SessionID == "" {
		p.SessionID = stringVal(m, "session_id")
	}
	if p.Summary == "" {
		p.Summary = stringVal(m, "summary")
	}
	return p, nil
}
