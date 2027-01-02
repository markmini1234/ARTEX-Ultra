package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Store is the read-only persistence surface used by the audit module.
type Store interface {
	TaskExploration(ctx context.Context, taskID int64) (int64, error)
	LoadGraph(ctx context.Context, explorationID int64) (GraphMeta, []Node, []Edge, error)
	GetReplay(ctx context.Context, sessionID string, runID int64) (Replay, error)
	ListActiveSessions(ctx context.Context, taskID string) ([]ActiveSession, error)
	ListActiveIntents(ctx context.Context, taskID string) ([]IntentRef, error)
	CoverageReport(ctx context.Context, taskID int64) (CoverageReport, error)
}

// PostgresStore is the production Store backed by the shared *sql.DB.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wraps an open *sql.DB.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

// TaskExploration resolves a task id to its exploration id.
func (s *PostgresStore) TaskExploration(ctx context.Context, taskID int64) (int64, error) {
	var expID int64
	err := s.db.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID)
	return expID, err
}

// LoadGraph reads an exploration header, nodes (with anchors) and edges.
func (s *PostgresStore) LoadGraph(ctx context.Context, explorationID int64) (GraphMeta, []Node, []Edge, error) {
	meta := GraphMeta{ID: explorationID}
	var desc sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT description, goal, status FROM explorations WHERE id=$1`, explorationID).
		Scan(&desc, &meta.Goal, &meta.Status)
	if err != nil {
		return meta, nil, nil, err
	}
	meta.Description = desc.String

	rows, err := s.db.QueryContext(ctx, `
SELECT id, kind, payload, priority, state,
       COALESCE(origin,''), COALESCE(owner,''), COALESCE(blocked_reason,''), COALESCE(delete_reason,''),
       created_at, updated_at, completed_at
FROM exploration_nodes
WHERE exploration_id=$1
ORDER BY created_at, id`, explorationID)
	if err != nil {
		return meta, nil, nil, err
	}
	nodes := []Node{}
	byID := map[int64]int{}
	for rows.Next() {
		var n Node
		var payload []byte
		var completed sql.NullTime
		if err := rows.Scan(&n.ID, &n.Kind, &payload, &n.Priority, &n.State,
			&n.Origin, &n.Owner, &n.BlockedReason, &n.DeleteReason,
			&n.CreatedAt, &n.UpdatedAt, &completed); err != nil {
			rows.Close()
			return meta, nil, nil, err
		}
		if len(payload) == 0 {
			payload = []byte("{}")
		}
		n.Payload = json.RawMessage(payload)
		if completed.Valid {
			t := completed.Time
			n.CompletedAt = &t
		}
		byID[n.ID] = len(nodes)
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return meta, nil, nil, err
	}
	rows.Close()

	if arows, aerr := s.db.QueryContext(ctx, `
SELECT ea.node_id, ea.asset_id
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id=ea.node_id
WHERE en.exploration_id=$1
ORDER BY ea.node_id, ea.asset_id`, explorationID); aerr == nil {
		for arows.Next() {
			var nid, aid int64
			if err := arows.Scan(&nid, &aid); err != nil {
				break
			}
			if i, ok := byID[nid]; ok {
				nodes[i].Anchors = append(nodes[i].Anchors, aid)
			}
		}
		arows.Close()
	}

	erows, err := s.db.QueryContext(ctx, `
SELECT src_id, dst_id, rel FROM exploration_edges
WHERE exploration_id=$1 ORDER BY created_at, src_id, dst_id, rel`, explorationID)
	if err != nil {
		return meta, nil, nil, err
	}
	defer erows.Close()
	edges := []Edge{}
	for erows.Next() {
		var e Edge
		if err := erows.Scan(&e.SrcID, &e.DstID, &e.Rel); err != nil {
			return meta, nil, nil, err
		}
		edges = append(edges, e)
	}
	return meta, nodes, edges, erows.Err()
}

func scanRun(sc interface{ Scan(...any) error }) (RunRecord, error) {
	var r RunRecord
	var profileID sql.NullInt64
	var spec, result []byte
	var started, finished sql.NullTime
	err := sc.Scan(&r.ID, &r.SessionID, &profileID, &r.Profile, &r.TaskID, &r.IntentID,
		&r.Adapter, &r.Status, &r.ExitCode, &r.ElapsedMS, &spec, &result, &r.Error,
		&started, &finished, &r.CreatedAt)
	if err != nil {
		return RunRecord{}, err
	}
	if profileID.Valid {
		v := profileID.Int64
		r.ProfileID = &v
	}
	if len(spec) > 0 {
		r.Spec = json.RawMessage(spec)
	}
	if len(result) > 0 {
		r.Result = json.RawMessage(result)
	}
	if started.Valid {
		t := started.Time
		r.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		r.FinishedAt = &t
	}
	return r, nil
}

// GetReplay loads one executor run (by session_id or run id) + messages and
// parses the structured result into facts/intents/findings/transcript.
func (s *PostgresStore) GetReplay(ctx context.Context, sessionID string, runID int64) (Replay, error) {
	var run RunRecord
	var err error
	const cols = `id, session_id, profile_id, profile, task_id, intent_id, adapter, status,
       exit_code, elapsed_ms, spec, result, error, started_at, finished_at, created_at`
	switch {
	case strings.TrimSpace(sessionID) != "":
		run, err = scanRun(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM ext_executor_runs WHERE session_id=$1`, sessionID))
	case runID > 0:
		run, err = scanRun(s.db.QueryRowContext(ctx, `SELECT `+cols+` FROM ext_executor_runs WHERE id=$1`, runID))
	default:
		return Replay{}, errors.New("session_id or run_id is required")
	}
	if err != nil {
		return Replay{}, err
	}
	msgRows, err := s.db.QueryContext(ctx, `
SELECT id, run_id, session_id, seq, role, COALESCE(kind,''), content, created_at
FROM ext_executor_messages
WHERE run_id=$1 OR (run_id IS NULL AND session_id=$2)
ORDER BY seq, id`, run.ID, run.SessionID)
	if err != nil {
		return Replay{}, err
	}
	defer msgRows.Close()
	msgs := []RunMessage{}
	for msgRows.Next() {
		var m RunMessage
		var rid sql.NullInt64
		if err := msgRows.Scan(&m.ID, &rid, &m.SessionID, &m.Seq, &m.Role, &m.Kind, &m.Content, &m.CreatedAt); err != nil {
			return Replay{}, err
		}
		if rid.Valid {
			v := rid.Int64
			m.RunID = &v
		}
		msgs = append(msgs, m)
	}
	if err := msgRows.Err(); err != nil {
		return Replay{}, err
	}
	return BuildReplay(run, msgs), nil
}

// BuildReplay converts a run + messages into the structured replay export.
func BuildReplay(run RunRecord, msgs []RunMessage) Replay {
	if msgs == nil {
		msgs = []RunMessage{}
	}
	rep := Replay{
		GeneratedAt: time.Now().UTC(),
		Run:         run,
		Messages:    msgs,
		Spec:        run.Spec,
		Result:      run.Result,
		Facts:       []json.RawMessage{},
		Intents:     []json.RawMessage{},
		Findings:    []json.RawMessage{},
		Transcript:  []json.RawMessage{},
	}
	if len(run.Result) > 0 && string(run.Result) != "null" {
		var parsed struct {
			Summary    string            `json:"summary"`
			Facts      []json.RawMessage `json:"facts"`
			Intents    []json.RawMessage `json:"intents"`
			Findings   []json.RawMessage `json:"findings"`
			Transcript []json.RawMessage `json:"transcript"`
		}
		if err := json.Unmarshal(run.Result, &parsed); err == nil {
			rep.Summary = parsed.Summary
			if parsed.Facts != nil {
				rep.Facts = parsed.Facts
			}
			if parsed.Intents != nil {
				rep.Intents = parsed.Intents
			}
			if parsed.Findings != nil {
				rep.Findings = parsed.Findings
			}
			if parsed.Transcript != nil {
				rep.Transcript = parsed.Transcript
			}
		}
	}
	return rep
}

// ListActiveSessions lists unfinished executor runs, optionally filtered by task.
func (s *PostgresStore) ListActiveSessions(ctx context.Context, taskID string) ([]ActiveSession, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, session_id, COALESCE(profile,''), COALESCE(adapter,''), COALESCE(task_id,''),
       COALESCE(intent_id,''), status, elapsed_ms, started_at, created_at
FROM ext_executor_runs
WHERE ($1 = '' OR task_id = $1)
  AND status NOT IN ('finished','failed','completed','cancelled','canceled',
                     'stopped','error','done','timeout')
ORDER BY created_at DESC
LIMIT 200`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ActiveSession{}
	for rows.Next() {
		var a ActiveSession
		var started sql.NullTime
		if err := rows.Scan(&a.RunID, &a.SessionID, &a.Profile, &a.Adapter, &a.TaskID,
			&a.IntentID, &a.Status, &a.ElapsedMS, &started, &a.CreatedAt); err != nil {
			return nil, err
		}
		if started.Valid {
			t := started.Time
			a.StartedAt = &t
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListActiveIntents lists open/running/paused intents, optionally by task.
func (s *PostgresStore) ListActiveIntents(ctx context.Context, taskID string) ([]IntentRef, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT n.id, n.exploration_id, COALESCE(t.id,0), COALESCE(e.goal,''),
       n.payload, n.state, n.priority, COALESCE(n.origin,''), COALESCE(n.owner,''), n.created_at
FROM exploration_nodes n
JOIN explorations e ON e.id=n.exploration_id
LEFT JOIN tasks t ON t.exploration_id=n.exploration_id
WHERE n.kind='intent' AND n.state IN ('open','running','paused')
  AND ($1 = '' OR CAST(COALESCE(t.id,0) AS text) = $1)
ORDER BY n.priority DESC, n.id
LIMIT 200`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IntentRef{}
	for rows.Next() {
		var it IntentRef
		var payload []byte
		if err := rows.Scan(&it.ID, &it.ExplorationID, &it.TaskID, &it.Goal,
			&payload, &it.State, &it.Priority, &it.Origin, &it.Owner, &it.CreatedAt); err != nil {
			return nil, err
		}
		if len(payload) == 0 {
			payload = []byte("{}")
		}
		n := Node{ID: it.ID, Kind: "intent", Payload: json.RawMessage(payload), State: it.State}
		it.Title = ExtractTitle(n)
		it.Summary = ExtractSummary(n)
		it.Sessions = []string{}
		out = append(out, it)
	}
	return out, rows.Err()
}
