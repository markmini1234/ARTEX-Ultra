// Package audit implements M8: DAG export (JSON / Graphviz DOT), timeline,
// graph diff, executor session replay, cooperative multi-harness view and a
// coverage report. All functionality is read-only and flag-gated
// (ext.audit.enabled, default off).
package audit

import (
	"encoding/json"
	"time"
)

// Node mirrors one exploration_nodes row.
type Node struct {
	ID            int64           `json:"id"`
	Kind          string          `json:"kind"`
	Payload       json.RawMessage `json:"payload"`
	Priority      int             `json:"priority"`
	State         string          `json:"state"`
	Origin        string          `json:"origin,omitempty"`
	Owner         string          `json:"owner,omitempty"`
	BlockedReason string          `json:"blocked_reason,omitempty"`
	DeleteReason  string          `json:"delete_reason,omitempty"`
	Anchors       []int64         `json:"anchors,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at,omitempty"`
	CompletedAt   *time.Time      `json:"completed_at,omitempty"`
}

// Edge mirrors one exploration_edges row.
type Edge struct {
	SrcID int64  `json:"src_id"`
	DstID int64  `json:"dst_id"`
	Rel   string `json:"rel"`
}

// TimelineEntry is one ordered graph event (intent/fact/finding/hint).
type TimelineEntry struct {
	Order   int             `json:"order"`
	NodeID  int64           `json:"node_id"`
	Kind    string          `json:"kind"`
	State   string          `json:"state"`
	At      time.Time       `json:"at"`
	Title   string          `json:"title"`
	Summary string          `json:"summary,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// ExportStats summarizes a DAG export.
type ExportStats struct {
	Nodes             int `json:"nodes"`
	Edges             int `json:"edges"`
	Intents           int `json:"intents"`
	Facts             int `json:"facts"`
	Findings          int `json:"findings"`
	Hints             int `json:"hints"`
	ConfirmedFindings int `json:"confirmed_findings"`
}

// Export is the full DAG + timeline for a task/exploration.
type Export struct {
	GeneratedAt   time.Time       `json:"generated_at"`
	Subject       string          `json:"subject"`
	TaskID        int64           `json:"task_id,omitempty"`
	ExplorationID int64           `json:"exploration_id"`
	Goal          string          `json:"goal"`
	Description   string          `json:"description,omitempty"`
	Status        string          `json:"status"`
	Nodes         []Node          `json:"nodes"`
	Edges         []Edge          `json:"edges"`
	Timeline      []TimelineEntry `json:"timeline"`
	Stats         ExportStats     `json:"stats"`
}

// GraphMeta is the exploration header.
type GraphMeta struct {
	ID          int64  `json:"id"`
	Description string `json:"description,omitempty"`
	Goal        string `json:"goal"`
	Status      string `json:"status"`
}

// NodeSummary is a compact node reference used by diff.
type NodeSummary struct {
	Key      string `json:"key"`
	ID       int64  `json:"id"`
	Kind     string `json:"kind"`
	State    string `json:"state"`
	Title    string `json:"title"`
	Priority int    `json:"priority"`
}

// NodeChange is a node present in both graphs but with changed fields.
type NodeChange struct {
	Key           string   `json:"key"`
	Kind          string   `json:"kind"`
	Title         string   `json:"title"`
	AState        string   `json:"a_state"`
	BState        string   `json:"b_state"`
	APriority     int      `json:"a_priority"`
	BPriority     int      `json:"b_priority"`
	ChangedFields []string `json:"changed_fields"`
	A             Node     `json:"a"`
	B             Node     `json:"b"`
}

// EdgeSummary is a diff edge keyed by node identities.
type EdgeSummary struct {
	Src string `json:"src"`
	Rel string `json:"rel"`
	Dst string `json:"dst"`
}

// DiffSummary counts graph differences.
type DiffSummary struct {
	Added          int `json:"added"`
	Removed        int `json:"removed"`
	Changed        int `json:"changed"`
	Unchanged      int `json:"unchanged"`
	EdgesAdded     int `json:"edges_added"`
	EdgesRemoved   int `json:"edges_removed"`
	EdgesUnchanged int `json:"edges_unchanged"`
}

// DiffSide identifies one side of a diff.
type DiffSide struct {
	TaskID        int64  `json:"task_id,omitempty"`
	ExplorationID int64  `json:"exploration_id"`
	Goal          string `json:"goal,omitempty"`
	Status        string `json:"status,omitempty"`
}

// DiffResult is the response for /audit/diff.
type DiffResult struct {
	A            DiffSide      `json:"a"`
	B            DiffSide      `json:"b"`
	Summary      DiffSummary   `json:"summary"`
	Added        []NodeSummary `json:"added"`
	Removed      []NodeSummary `json:"removed"`
	Changed      []NodeChange  `json:"changed"`
	EdgesAdded   []EdgeSummary `json:"edges_added"`
	EdgesRemoved []EdgeSummary `json:"edges_removed"`
}

// RunRecord mirrors ext_executor_runs.
type RunRecord struct {
	ID         int64           `json:"id"`
	SessionID  string          `json:"session_id"`
	ProfileID  *int64          `json:"profile_id,omitempty"`
	Profile    string          `json:"profile,omitempty"`
	TaskID     string          `json:"task_id,omitempty"`
	IntentID   string          `json:"intent_id,omitempty"`
	Adapter    string          `json:"adapter,omitempty"`
	Status     string          `json:"status"`
	ExitCode   int             `json:"exit_code"`
	ElapsedMS  int64           `json:"elapsed_ms"`
	Spec       json.RawMessage `json:"spec,omitempty"`
	Result     json.RawMessage `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	CreatedAt  time.Time       `json:"created_at"`
}

// RunMessage mirrors ext_executor_messages.
type RunMessage struct {
	ID        int64     `json:"id"`
	RunID     *int64    `json:"run_id,omitempty"`
	SessionID string    `json:"session_id"`
	Seq       int       `json:"seq"`
	Role      string    `json:"role"`
	Kind      string    `json:"kind,omitempty"`
	Content   string    `json:"content"`
	CreatedAt time.Time `json:"created_at"`
}

// Replay is the structured session replay export.
type Replay struct {
	GeneratedAt time.Time         `json:"generated_at"`
	Run         RunRecord         `json:"run"`
	Messages    []RunMessage      `json:"messages"`
	Spec        json.RawMessage   `json:"spec,omitempty"`
	Result      json.RawMessage   `json:"result,omitempty"`
	Summary     string            `json:"summary,omitempty"`
	Facts       []json.RawMessage `json:"facts"`
	Intents     []json.RawMessage `json:"intents"`
	Findings    []json.RawMessage `json:"findings"`
	Transcript  []json.RawMessage `json:"transcript"`
}

// ActiveSession is one active executor run in the cooperative view.
type ActiveSession struct {
	RunID     int64      `json:"run_id"`
	SessionID string     `json:"session_id"`
	Profile   string     `json:"profile,omitempty"`
	Adapter   string     `json:"adapter,omitempty"`
	TaskID    string     `json:"task_id,omitempty"`
	IntentID  string     `json:"intent_id,omitempty"`
	Status    string     `json:"status"`
	ElapsedMS int64      `json:"elapsed_ms"`
	StartedAt *time.Time `json:"started_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

// IntentRef is one active graph intent shown alongside executor sessions.
type IntentRef struct {
	ID            int64     `json:"id"`
	ExplorationID int64     `json:"exploration_id"`
	TaskID        int64     `json:"task_id,omitempty"`
	Goal          string    `json:"goal,omitempty"`
	Title         string    `json:"title"`
	Summary       string    `json:"summary,omitempty"`
	State         string    `json:"state"`
	Priority      int       `json:"priority"`
	Origin        string    `json:"origin,omitempty"`
	Owner         string    `json:"owner,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	Sessions      []string  `json:"sessions"`
}

// CooperativeView lists active executor sessions + active intents.
type CooperativeView struct {
	GeneratedAt    time.Time       `json:"generated_at"`
	TaskID         string          `json:"task_id,omitempty"`
	ActiveSessions []ActiveSession `json:"active_sessions"`
	Intents        []IntentRef     `json:"intents"`
}

// CoverageAsset is one in-scope asset reference.
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// ClassDimensionCoverage is one OWASP-style weakness dimension aggregate.
type ClassDimensionCoverage struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// AssetClassCoverage is one asset's tested/missing weakness dimensions.
type AssetClassCoverage struct {
	AssetID int64    `json:"asset_id"`
	Label   string   `json:"label"`
	Type    string   `json:"type"`
	Tested  []string `json:"tested"`
	Missing []string `json:"missing"`
}

// ClassCoverage is the per-asset weakness matrix.
type ClassCoverage struct {
	Dimensions     []ClassDimensionCoverage `json:"dimensions"`
	Assets         []AssetClassCoverage     `json:"assets"`
	AssetsTotal    int                      `json:"assets_total"`
	AssetsWithGaps int                      `json:"assets_with_gaps"`
	Truncated      bool                     `json:"truncated"`
}

// FindingsSummary counts findings by status/severity.
type FindingsSummary struct {
	Total      int            `json:"total"`
	ByStatus   map[string]int `json:"by_status"`
	BySeverity map[string]int `json:"by_severity"`
}

// CoverageReport is the response for /audit/coverage.
type CoverageReport struct {
	GeneratedAt   time.Time        `json:"generated_at"`
	TaskID        int64            `json:"task_id"`
	ExplorationID int64            `json:"exploration_id,omitempty"`
	Enabled       bool             `json:"enabled"`
	ScopeRows     int              `json:"scope_rows"`
	Denominator   int              `json:"denominator"`
	Tested        int              `json:"tested"`
	Pct           *float64         `json:"pct"`
	ByType        []CoverageByType `json:"by_type"`
	Classes       *ClassCoverage   `json:"classes,omitempty"`
	Findings      FindingsSummary  `json:"findings"`
	Untested      []CoverageAsset  `json:"untested"`
}
