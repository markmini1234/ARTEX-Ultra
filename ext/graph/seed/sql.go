package seed

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
)

// SQLStore is the PostgreSQL implementation of Store (applied by ext/schema.sql).
type SQLStore struct {
	DB *sql.DB
}

// NewSQLStore wraps an open *sql.DB.
func NewSQLStore(db *sql.DB) *SQLStore { return &SQLStore{DB: db} }

// LoadExistingIntents returns existing intent nodes for dedupe.
func (s *SQLStore) LoadExistingIntents(ctx context.Context, explorationID int64) ([]ExistingNode, error) {
	if s == nil || s.DB == nil {
		return nil, fmt.Errorf("seed: store not configured")
	}
	rows, err := s.DB.QueryContext(ctx, `
SELECT id, kind, state, COALESCE(payload->>'summary',''), COALESCE(payload->>'seed_key','')
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent'
ORDER BY id DESC LIMIT 5000`, explorationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ExistingNode{}
	for rows.Next() {
		var n ExistingNode
		if err := rows.Scan(&n.ID, &n.Kind, &n.State, &n.Summary, &n.SeedKey); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// InsertSeedIntent persists one seeded intent atomically with its seed ledger
// row and anchors, returning inserted=false + the existing node id on dedupe.
func (s *SQLStore) InsertSeedIntent(ctx context.Context, explorationID int64, rec IntentRecord) (nodeID int64, inserted bool, existingID int64, err error) {
	if s == nil || s.DB == nil {
		return 0, false, 0, fmt.Errorf("seed: store not configured")
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('ext_graph_seed:' || ($1::bigint)::text))`, explorationID); err != nil {
		return 0, false, 0, err
	}
	var exID int64
	err = tx.QueryRowContext(ctx, `
SELECT id FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent'
  AND (payload->>'seed_key'=$2 OR payload->>'summary'=$3)
ORDER BY id LIMIT 1`, explorationID, rec.Key, rec.Summary).Scan(&exID)
	if err == nil {
		return 0, false, exID, nil
	}
	if err != sql.ErrNoRows {
		return 0, false, 0, err
	}
	var ledgerNodeID sql.NullInt64
	err = tx.QueryRowContext(ctx, `
SELECT node_id FROM ext_graph_seed_intents WHERE exploration_id=$1 AND seed_key=$2`,
		explorationID, rec.Key).Scan(&ledgerNodeID)
	if err == nil {
		if ledgerNodeID.Valid && ledgerNodeID.Int64 > 0 {
			return 0, false, ledgerNodeID.Int64, nil
		}
		// The seeded node was hard-deleted: drop the stale ledger row and reseed.
		if _, derr := tx.ExecContext(ctx, `DELETE FROM ext_graph_seed_intents WHERE exploration_id=$1 AND seed_key=$2`, explorationID, rec.Key); derr != nil {
			return 0, false, 0, derr
		}
	} else if err != sql.ErrNoRows {
		return 0, false, 0, err
	}
	payload, _ := json.Marshal(rec.Payload())
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'intent', $2::jsonb, $3, 'open', $4)
RETURNING id`, explorationID, string(payload), rec.Priority, "seeder").Scan(&nodeID); err != nil {
		return 0, false, 0, err
	}
	for _, aid := range rec.AssetIDs {
		if aid <= 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, nodeID, aid); err != nil {
			return 0, false, 0, err
		}
	}
	var originID int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND state='origin' ORDER BY id LIMIT 1`, explorationID).Scan(&originID); err == nil && originID > 0 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES ($1,$2,'derived_from',$3) ON CONFLICT DO NOTHING`, explorationID, originID, nodeID); err != nil {
			return 0, false, 0, err
		}
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO ext_graph_seed_intents(exploration_id, seed_key, node_id, family, surface_key)
VALUES ($1,$2,$3,$4,$5)`, explorationID, rec.Key, nodeID, rec.Family, rec.SurfaceKey); err != nil {
		return 0, false, 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, 0, err
	}
	return nodeID, true, 0, nil
}

// LoadSurfaces derives the surface map for an expression from anchors and task
// scope (assets + endpoint surfaces + explicit routes).
func (s *SQLStore) LoadSurfaces(ctx context.Context, explorationID, taskID int64) ([]Surface, error) {
	if s == nil || s.DB == nil {
		return nil, fmt.Errorf("seed: store not configured")
	}
	var out []Surface
	if explorationID > 0 {
		rows, err := s.DB.QueryContext(ctx, `
WITH target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label,
         COALESCE(a.url, '') AS url
  FROM assets a
  WHERE a.id IN (
        SELECT ea.asset_id FROM exploration_anchors ea
        JOIN exploration_nodes en ON en.id = ea.node_id
        WHERE en.exploration_id = $1)
     OR a.id IN (
        SELECT a2.id FROM assets a2
        JOIN task_scope ts ON ts.task_id = $2 AND (
          (ts.kind='company' AND a2.company_id = ts.company_id)
       OR (ts.kind='root_domain' AND a2.root_domain = ts.domain)
       OR (ts.kind='subdomain' AND a2.domain = ts.domain)
       OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a2.ip))
       OR (ts.kind='icp' AND lower(regexp_replace(COALESCE(a2.icp,''), '[[:space:]]+', '', 'g')) = ts.value)
       OR (ts.kind='keyword' AND (a2.domain ILIKE '%'||ts.value||'%' OR COALESCE(a2.app_name,'') ILIKE '%'||ts.value||'%'))
        ))
  ORDER BY a.id LIMIT 2000
)
SELECT id, type, label, url FROM target`, explorationID, taskID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var typ, label, rawURL string
			if err := rows.Scan(&id, &typ, &label, &rawURL); err != nil {
				rows.Close()
				return nil, err
			}
			kind := "asset"
			if typ == "endpoint" {
				kind = "endpoint"
			}
			out = append(out, Surface{
				Key: fmt.Sprintf("asset:%d", id), Kind: kind, Label: label,
				AssetID: id, URL: rawURL, Target: label,
			})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		rrows, err := s.DB.QueryContext(ctx, `
SELECT COALESCE(asset_id,0), method, path, label FROM ext_graph_routes
WHERE exploration_id=$1 ORDER BY id LIMIT 2000`, explorationID)
		if err == nil {
			for rrows.Next() {
				var aid int64
				var method, path, label string
				if err := rrows.Scan(&aid, &method, &path, &label); err != nil {
					break
				}
				method = strings.ToUpper(strings.TrimSpace(method))
				if label == "" {
					label = strings.TrimSpace(method + " " + path)
				}
				out = append(out, Surface{
					Key: fmt.Sprintf("route:%s:%s", method, path), Kind: "route", Label: label,
					AssetID: aid, Method: method, Path: path, Target: label,
				})
			}
			rrows.Close()
		}
	}
	return NormalizeSurfaces(out), nil
}
