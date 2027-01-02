// Package executor implements CAIRN-style external harness executor adapters
// for claudecode, codex, pi and opencode. Each intent/run becomes one
// non-interactive CLI session whose graph snapshot is written to a file (never
// passed on argv) and whose stdout JSON/JSONL is parsed into structured
// facts/intents/findings.
package executor

import "time"

// SessionSpec describes one external executor session.
type SessionSpec struct {
	SessionID   string            `json:"session_id"`
	TaskID      string            `json:"task_id,omitempty"`
	IntentID    string            `json:"intent_id,omitempty"`
	Profile     string            `json:"profile,omitempty"`
	Adapter     string            `json:"adapter,omitempty"`
	Model       string            `json:"model,omitempty"`
	Brief       string            `json:"brief,omitempty"`
	Context     string            `json:"context,omitempty"`
	Scope       []string          `json:"scope,omitempty"`
	Proxy       string            `json:"proxy,omitempty"`
	Timeout     time.Duration     `json:"timeout,omitempty"`
	MaxTurns    int               `json:"max_turns,omitempty"`
	MaxTokens   int               `json:"max_tokens,omitempty"`
	WorkDir     string            `json:"work_dir,omitempty"`
	ExtraArgs   []string          `json:"extra_args,omitempty"`
	Env         map[string]string `json:"env,omitempty"`
	SubmitURL   string            `json:"submit_url,omitempty"`
	SubmitToken string            `json:"-"`
	// GraphSnapshot is the YAML graph snapshot. It is written to
	// <workdir>/graph.yaml and referenced by path; it is never placed in argv.
	GraphSnapshot string `json:"graph_snapshot,omitempty"`
	// Credentials are injected into the child environment only, never argv or
	// persisted JSON.
	Credentials  map[string]string `json:"-"`
	UseContainer bool              `json:"use_container,omitempty"`
}

// Fact is a structured fact produced by an external run.
type Fact struct {
	Kind       string         `json:"kind,omitempty"`
	Title      string         `json:"title,omitempty"`
	Content    string         `json:"content,omitempty"`
	Source     string         `json:"source,omitempty"`
	Confidence float64        `json:"confidence,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

// Intent is a new exploration intent proposed by an external run.
type Intent struct {
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Target      string         `json:"target,omitempty"`
	VulnClass   string         `json:"vuln_class,omitempty"`
	Priority    int            `json:"priority,omitempty"`
	ParentID    string         `json:"parent_id,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// Finding is a structured finding produced by an external run.
type Finding struct {
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description,omitempty"`
	Severity    string         `json:"severity,omitempty"`
	Target      string         `json:"target,omitempty"`
	Endpoint    string         `json:"endpoint,omitempty"`
	Evidence    string         `json:"evidence,omitempty"`
	Repro       string         `json:"repro,omitempty"`
	Data        map[string]any `json:"data,omitempty"`
}

// Message is one transcript entry captured from the harness output.
type Message struct {
	Role    string `json:"role"`
	Kind    string `json:"kind,omitempty"`
	Content string `json:"content"`
}

// SessionResult is the structured outcome of one SessionSpec run.
type SessionResult struct {
	SessionID  string    `json:"session_id"`
	Adapter    string    `json:"adapter"`
	Profile    string    `json:"profile,omitempty"`
	TaskID     string    `json:"task_id,omitempty"`
	IntentID   string    `json:"intent_id,omitempty"`
	WorkDir    string    `json:"work_dir,omitempty"`
	GraphFile  string    `json:"graph_file,omitempty"`
	Facts      []Fact    `json:"facts,omitempty"`
	Intents    []Intent  `json:"intents,omitempty"`
	Findings   []Finding `json:"findings,omitempty"`
	Transcript []Message `json:"transcript,omitempty"`
	Summary    string    `json:"summary,omitempty"`
	ExitCode   int       `json:"exit_code"`
	ElapsedMS  int64     `json:"elapsed_ms"`
	TimedOut   bool      `json:"timed_out,omitempty"`
	RawOutput  string    `json:"raw_output,omitempty"`
	Stderr     string    `json:"stderr,omitempty"`
	Error      string    `json:"error,omitempty"`
}
