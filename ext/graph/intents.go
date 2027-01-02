package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// IntentDropInput asks to drop/cancel one intent with a mandatory reason.
// The default (soft) mode sets state='deleted' + delete_reason, preserving the
// intent node and all its lineage/history (same mechanics as core SoftDeleteIntent).
type IntentDropInput struct {
	IntentID      int64  `json:"intent_id"`
	ExplorationID int64  `json:"exploration_id,omitempty"`
	Reason        string `json:"reason"`
	Mode          string `json:"mode,omitempty"` // soft (default)
	Actor         string `json:"actor,omitempty"`
}

// IntentDropResult describes the committed drop.
type IntentDropResult struct {
	IntentID      int64     `json:"intent_id"`
	ExplorationID int64     `json:"exploration_id"`
	State         string    `json:"state"`
	DeleteReason  string    `json:"delete_reason"`
	Summary       string    `json:"summary,omitempty"`
	Actor         string    `json:"actor,omitempty"`
	DroppedAt     time.Time `json:"dropped_at"`
}

// IntentDropStore performs the soft drop in storage.
type IntentDropStore interface {
	DropIntent(ctx context.Context, in IntentDropInput) (IntentDropResult, error)
}

// IntentDropService validates intent drop requests.
type IntentDropService struct {
	Store IntentDropStore
}

// Drop validates reason/mode and delegates to the store.
func (s *IntentDropService) Drop(ctx context.Context, in IntentDropInput) (IntentDropResult, error) {
	if s == nil || s.Store == nil {
		return IntentDropResult{}, fmt.Errorf("graph: intent drop store not configured")
	}
	if in.IntentID <= 0 {
		return IntentDropResult{}, fmt.Errorf("graph: intent id is required")
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" {
		return IntentDropResult{}, fmt.Errorf("graph: reason is required")
	}
	in.Mode = strings.ToLower(strings.TrimSpace(in.Mode))
	if in.Mode == "" {
		in.Mode = "soft"
	}
	if in.Mode != "soft" {
		return IntentDropResult{}, fmt.Errorf("graph: unsupported drop mode %q (soft preserves history)", in.Mode)
	}
	return s.Store.DropIntent(ctx, in)
}

// SQLIntentDropStore implements soft intent drop on exploration_nodes.
type SQLIntentDropStore struct {
	DB *sql.DB
}

// NewSQLIntentDropStore wraps an open *sql.DB.
func NewSQLIntentDropStore(db *sql.DB) *SQLIntentDropStore { return &SQLIntentDropStore{DB: db} }

// DropIntent sets state='deleted', delete_reason=reason, keeps node/edges/anchors
// and removes side-question sessions (mirrors db.ExplorationStore.SoftDeleteIntent).
func (s *SQLIntentDropStore) DropIntent(ctx context.Context, in IntentDropInput) (IntentDropResult, error) {
	out := IntentDropResult{IntentID: in.IntentID, Actor: in.Actor}
	if s == nil || s.DB == nil {
		return out, fmt.Errorf("graph: intent drop store not configured")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	var expID int64
	var state string
	var payload []byte
	query := `SELECT exploration_id, state, payload FROM exploration_nodes
WHERE id=$1 AND kind='intent' FOR UPDATE`
	args := []any{in.IntentID}
	if in.ExplorationID > 0 {
		query = `SELECT exploration_id, state, payload FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE`
		args = append(args, in.ExplorationID)
	}
	err = tx.QueryRowContext(ctx, query, args...).Scan(&expID, &state, &payload)
	if err == sql.ErrNoRows {
		return out, ErrNotFound
	}
	if err != nil {
		return out, err
	}
	switch state {
	case "open", "running", "paused":
	default:
		return out, fmt.Errorf("graph: intent state %s cannot be dropped: %w", state, ErrConflict)
	}
	if _, err := tx.ExecContext(ctx, `
UPDATE exploration_nodes
SET state='deleted', delete_reason=$3, blocked_reason=NULL,
    content_version=content_version+1, completed_at=now()
WHERE id=$1 AND exploration_id=$2`, in.IntentID, expID, in.Reason); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM side_question_sessions WHERE intent_id=$1`, in.IntentID); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	var p map[string]any
	if json.Unmarshal(payload, &p) == nil {
		if sm, ok := p["summary"].(string); ok {
			out.Summary = sm
		}
	}
	out.ExplorationID = expID
	out.State = "deleted"
	out.DeleteReason = in.Reason
	out.DroppedAt = time.Now().UTC()
	return out, nil
}

// ErrConflict marks an invalid state transition.
var ErrConflict = errors.New("conflict")
