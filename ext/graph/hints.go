// Package graph implements the M2 exploration-graph protocol extensions:
// operator hints CRUD, reasoner/planner intent drop audit API, verified
// completion, deterministic seeding and budget helpers. All routes live under
// /api/ext/graph and are mounted by the ext kernel module registry.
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

// ErrNotFound is returned when a hint/intent/row does not exist.
var ErrNotFound = errors.New("not found")

// Hint is one operator hint mirrored into the exploration graph as a
// kind='hint' node (ext_graph_hints tracks origin/author/audit metadata).
type Hint struct {
	ID            int64      `json:"id"`
	NodeID        int64      `json:"node_id"`
	ExplorationID int64      `json:"exploration_id"`
	TaskID        int64      `json:"task_id,omitempty"`
	Text          string     `json:"text"`
	AssetIDs      []int64    `json:"asset_ids"`
	Origin        string     `json:"origin"`
	Author        string     `json:"author,omitempty"`
	State         string     `json:"state"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	DeletedAt     *time.Time `json:"deleted_at,omitempty"`
}

// HintFilter narrows ListHints.
type HintFilter struct {
	ExplorationID  int64
	TaskID         int64
	NodeID         int64
	IncludeDeleted bool
	Limit          int
}

// HintInput creates a hint. At least one of ExplorationID/TaskID is required.
type HintInput struct {
	ExplorationID int64   `json:"exploration_id"`
	TaskID        int64   `json:"task_id"`
	Text          string  `json:"text"`
	AssetIDs      []int64 `json:"asset_ids"`
	Origin        string  `json:"origin"`
	Author        string  `json:"author"`
}

// HintPatch updates mutable hint fields.
type HintPatch struct {
	Text     *string  `json:"text"`
	AssetIDs *[]int64 `json:"asset_ids"`
	Origin   *string  `json:"origin"`
	Author   *string  `json:"author"`
}

// HintStore persists hints in ext_graph_hints + exploration_nodes.
type HintStore interface {
	ListHints(ctx context.Context, f HintFilter) ([]Hint, error)
	GetHint(ctx context.Context, id int64) (Hint, error)
	CreateHint(ctx context.Context, in HintInput) (Hint, error)
	UpdateHint(ctx context.Context, id int64, p HintPatch) (Hint, error)
	DeleteHint(ctx context.Context, id int64) error
}

// HintsService validates hint CRUD before delegating to the store.
type HintsService struct {
	Store HintStore
}

func normalizeAssetIDs(in []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(in))
	for _, id := range in {
		if id <= 0 || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// List returns hints for a task/exploration/node.
func (s *HintsService) List(ctx context.Context, f HintFilter) ([]Hint, error) {
	if s == nil || s.Store == nil {
		return nil, fmt.Errorf("graph: hints store not configured")
	}
	if f.ExplorationID <= 0 && f.TaskID <= 0 && f.NodeID <= 0 {
		return nil, fmt.Errorf("graph: task_id, exploration_id or node_id is required")
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	return s.Store.ListHints(ctx, f)
}

// Get fetches one hint by id.
func (s *HintsService) Get(ctx context.Context, id int64) (Hint, error) {
	if s == nil || s.Store == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	if id <= 0 {
		return Hint{}, fmt.Errorf("graph: hint id is required")
	}
	return s.Store.GetHint(ctx, id)
}

// Create adds an operator hint (mirrored as kind='hint', never an intent).
func (s *HintsService) Create(ctx context.Context, in HintInput) (Hint, error) {
	if s == nil || s.Store == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	in.Text = strings.TrimSpace(in.Text)
	if in.Text == "" {
		return Hint{}, fmt.Errorf("graph: text is required")
	}
	if len([]rune(in.Text)) > 20000 {
		return Hint{}, fmt.Errorf("graph: text too long")
	}
	if in.ExplorationID <= 0 && in.TaskID <= 0 {
		return Hint{}, fmt.Errorf("graph: exploration_id or task_id is required")
	}
	in.Origin = strings.TrimSpace(in.Origin)
	if in.Origin == "" {
		in.Origin = "operator"
	}
	in.Author = strings.TrimSpace(in.Author)
	in.AssetIDs = normalizeAssetIDs(in.AssetIDs)
	return s.Store.CreateHint(ctx, in)
}

// Update edits an existing non-deleted hint.
func (s *HintsService) Update(ctx context.Context, id int64, p HintPatch) (Hint, error) {
	if s == nil || s.Store == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	if id <= 0 {
		return Hint{}, fmt.Errorf("graph: hint id is required")
	}
	if p.Text != nil {
		t := strings.TrimSpace(*p.Text)
		if t == "" {
			return Hint{}, fmt.Errorf("graph: text cannot be empty")
		}
		if len([]rune(t)) > 20000 {
			return Hint{}, fmt.Errorf("graph: text too long")
		}
		p.Text = &t
	}
	if p.AssetIDs != nil {
		ids := normalizeAssetIDs(*p.AssetIDs)
		p.AssetIDs = &ids
	}
	if p.Origin != nil {
		o := strings.TrimSpace(*p.Origin)
		if o == "" {
			o = "operator"
		}
		p.Origin = &o
	}
	if p.Author != nil {
		a := strings.TrimSpace(*p.Author)
		p.Author = &a
	}
	return s.Store.UpdateHint(ctx, id, p)
}

// Delete soft-deletes a hint (deleted_at + node state='consumed').
func (s *HintsService) Delete(ctx context.Context, id int64) error {
	if s == nil || s.Store == nil {
		return fmt.Errorf("graph: hints store not configured")
	}
	if id <= 0 {
		return fmt.Errorf("graph: hint id is required")
	}
	return s.Store.DeleteHint(ctx, id)
}

// SQLHintStore is the PostgreSQL HintStore implementation.
type SQLHintStore struct {
	DB *sql.DB
}

// NewSQLHintStore wraps an open *sql.DB.
func NewSQLHintStore(db *sql.DB) *SQLHintStore { return &SQLHintStore{DB: db} }

func resolveExploration(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, explorationID, taskID int64) (int64, error) {
	if explorationID > 0 {
		return explorationID, nil
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("graph: exploration_id or task_id is required")
	}
	var expID int64
	if err := q.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		if err == sql.ErrNoRows {
			return 0, ErrNotFound
		}
		return 0, err
	}
	return expID, nil
}

func scanHint(row interface{ Scan(...any) error }) (Hint, error) {
	var h Hint
	var assetRaw []byte
	var deleted sql.NullTime
	err := row.Scan(&h.ID, &h.ExplorationID, &h.TaskID, &h.NodeID, &h.Text, &assetRaw,
		&h.Origin, &h.Author, &h.State, &h.CreatedAt, &h.UpdatedAt, &deleted)
	if err != nil {
		return Hint{}, err
	}
	h.AssetIDs = []int64{}
	if len(assetRaw) > 0 {
		_ = json.Unmarshal(assetRaw, &h.AssetIDs)
	}
	if deleted.Valid {
		t := deleted.Time
		h.DeletedAt = &t
	}
	return h, nil
}

const hintSelectCols = `id, exploration_id, COALESCE(task_id,0), COALESCE(node_id,0), text, asset_ids,
       origin, author, state, created_at, updated_at, deleted_at`

// ListHints lists hints newest first.
func (s *SQLHintStore) ListHints(ctx context.Context, f HintFilter) ([]Hint, error) {
	if s == nil || s.DB == nil {
		return nil, fmt.Errorf("graph: hints store not configured")
	}
	where := []string{"1=1"}
	args := []any{}
	add := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if f.ExplorationID > 0 {
		where = append(where, "exploration_id="+add(f.ExplorationID))
	}
	if f.TaskID > 0 {
		where = append(where, "task_id="+add(f.TaskID))
	}
	if f.NodeID > 0 {
		where = append(where, "node_id="+add(f.NodeID))
	}
	if !f.IncludeDeleted {
		where = append(where, "deleted_at IS NULL")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + hintSelectCols + ` FROM ext_graph_hints WHERE ` +
		strings.Join(where, " AND ") + ` ORDER BY created_at DESC, id DESC LIMIT ` + add(limit)
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hint{}
	for rows.Next() {
		h, err := scanHint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// GetHint fetches one hint by id.
func (s *SQLHintStore) GetHint(ctx context.Context, id int64) (Hint, error) {
	if s == nil || s.DB == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	h, err := scanHint(s.DB.QueryRowContext(ctx, `SELECT `+hintSelectCols+` FROM ext_graph_hints WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return Hint{}, ErrNotFound
	}
	return h, err
}

// CreateHint inserts the exploration_nodes kind='hint' node + anchors + metadata.
func (s *SQLHintStore) CreateHint(ctx context.Context, in HintInput) (Hint, error) {
	if s == nil || s.DB == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Hint{}, err
	}
	defer tx.Rollback()
	expID, err := resolveExploration(ctx, tx, in.ExplorationID, in.TaskID)
	if err != nil {
		return Hint{}, err
	}
	taskID := in.TaskID
	if taskID <= 0 {
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(id,0) FROM tasks WHERE exploration_id=$1 LIMIT 1`, expID).Scan(&taskID)
	}
	payload := map[string]any{"text": in.Text, "source": "operator_hint"}
	if in.Origin != "" {
		payload["origin"] = in.Origin
	}
	if in.Author != "" {
		payload["author"] = in.Author
	}
	raw, _ := json.Marshal(payload)
	var nodeID int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'hint', $2::jsonb, 0, 'active', $3)
RETURNING id`, expID, string(raw), in.Origin).Scan(&nodeID); err != nil {
		return Hint{}, err
	}
	assetRaw, _ := json.Marshal(in.AssetIDs)
	if len(in.AssetIDs) == 0 {
		assetRaw = []byte("[]")
	}
	for _, aid := range in.AssetIDs {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, nodeID, aid); err != nil {
			return Hint{}, err
		}
	}
	var h Hint
	var deleted sql.NullTime
	err = tx.QueryRowContext(ctx, `
INSERT INTO ext_graph_hints(exploration_id, task_id, node_id, text, asset_ids, origin, author, state)
VALUES ($1, NULLIF($2,0), $3, $4, $5::jsonb, $6, $7, 'active')
RETURNING id, exploration_id, COALESCE(task_id,0), COALESCE(node_id,0), text, asset_ids,
          origin, author, state, created_at, updated_at, deleted_at`,
		expID, taskID, nodeID, in.Text, string(assetRaw), in.Origin, in.Author).
		Scan(&h.ID, &h.ExplorationID, &h.TaskID, &h.NodeID, &h.Text, &assetRaw,
			&h.Origin, &h.Author, &h.State, &h.CreatedAt, &h.UpdatedAt, &deleted)
	if err != nil {
		return Hint{}, err
	}
	h.AssetIDs = in.AssetIDs
	if h.AssetIDs == nil {
		h.AssetIDs = []int64{}
	}
	if err := tx.Commit(); err != nil {
		return Hint{}, err
	}
	return h, nil
}

// UpdateHint updates text/anchors/origin/author and mirrors the node payload.
func (s *SQLHintStore) UpdateHint(ctx context.Context, id int64, p HintPatch) (Hint, error) {
	if s == nil || s.DB == nil {
		return Hint{}, fmt.Errorf("graph: hints store not configured")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Hint{}, err
	}
	defer tx.Rollback()
	var cur Hint
	var assetRaw []byte
	var deleted sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT `+hintSelectCols+` FROM ext_graph_hints WHERE id=$1 FOR UPDATE`, id).
		Scan(&cur.ID, &cur.ExplorationID, &cur.TaskID, &cur.NodeID, &cur.Text, &assetRaw,
			&cur.Origin, &cur.Author, &cur.State, &cur.CreatedAt, &cur.UpdatedAt, &deleted)
	if err == sql.ErrNoRows {
		return Hint{}, ErrNotFound
	}
	if err != nil {
		return Hint{}, err
	}
	if deleted.Valid {
		return Hint{}, ErrNotFound
	}
	_ = json.Unmarshal(assetRaw, &cur.AssetIDs)
	if cur.AssetIDs == nil {
		cur.AssetIDs = []int64{}
	}
	if p.Text != nil {
		cur.Text = *p.Text
	}
	if p.AssetIDs != nil {
		cur.AssetIDs = *p.AssetIDs
	}
	if p.Origin != nil {
		cur.Origin = *p.Origin
	}
	if p.Author != nil {
		cur.Author = *p.Author
	}
	newAssetRaw, _ := json.Marshal(cur.AssetIDs)
	if cur.NodeID > 0 {
		payload := map[string]any{"text": cur.Text, "source": "operator_hint", "origin": cur.Origin}
		if cur.Author != "" {
			payload["author"] = cur.Author
		}
		raw, _ := json.Marshal(payload)
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET payload=$1::jsonb, origin=$2 WHERE id=$3 AND exploration_id=$4 AND kind='hint'`,
			string(raw), cur.Origin, cur.NodeID, cur.ExplorationID); err != nil {
			return Hint{}, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM exploration_anchors WHERE node_id=$1`, cur.NodeID); err != nil {
			return Hint{}, err
		}
		for _, aid := range cur.AssetIDs {
			if aid > 0 {
				if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, cur.NodeID, aid); err != nil {
					return Hint{}, err
				}
			}
		}
	}
	var deletedOut sql.NullTime
	if err := tx.QueryRowContext(ctx, `
UPDATE ext_graph_hints
SET text=$2, asset_ids=$3::jsonb, origin=$4, author=$5, updated_at=now()
WHERE id=$1
RETURNING id, exploration_id, COALESCE(task_id,0), COALESCE(node_id,0), text, asset_ids,
          origin, author, state, created_at, updated_at, deleted_at`,
		id, cur.Text, string(newAssetRaw), cur.Origin, cur.Author).
		Scan(&cur.ID, &cur.ExplorationID, &cur.TaskID, &cur.NodeID, &cur.Text, &assetRaw,
			&cur.Origin, &cur.Author, &cur.State, &cur.CreatedAt, &cur.UpdatedAt, &deletedOut); err != nil {
		return Hint{}, err
	}
	cur.AssetIDs = []int64{}
	if len(assetRaw) > 0 {
		_ = json.Unmarshal(assetRaw, &cur.AssetIDs)
	}
	if err := tx.Commit(); err != nil {
		return Hint{}, err
	}
	return cur, nil
}

// DeleteHint soft-deletes the hint and marks the graph node consumed (history kept).
func (s *SQLHintStore) DeleteHint(ctx context.Context, id int64) error {
	if s == nil || s.DB == nil {
		return fmt.Errorf("graph: hints store not configured")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var nodeID sql.NullInt64
	var deleted sql.NullTime
	err = tx.QueryRowContext(ctx, `SELECT node_id, deleted_at FROM ext_graph_hints WHERE id=$1 FOR UPDATE`, id).Scan(&nodeID, &deleted)
	if err == sql.ErrNoRows {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if deleted.Valid {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `UPDATE ext_graph_hints SET deleted_at=now(), state='deleted', updated_at=now() WHERE id=$1`, id); err != nil {
		return err
	}
	if nodeID.Valid && nodeID.Int64 > 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes SET state='consumed', content_version=content_version+1 WHERE id=$1 AND kind='hint'`, nodeID.Int64); err != nil {
			return err
		}
	}
	return tx.Commit()
}
