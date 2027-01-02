package recon

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// SQLUpstreamSink writes normalized recon discoveries into the upstream
// assets table behind the ext.recon.upstream.enabled flag. All writes are
// additive and safe on conflict; failures are logged by the engine but never
// fail the recon job.
type SQLUpstreamSink struct{ db *sql.DB }

func NewSQLUpstreamSink(db *sql.DB) *SQLUpstreamSink { return &SQLUpstreamSink{db: db} }

func taskIDsLiteral(taskID string) string {
	if id, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64); err == nil && id > 0 {
		return fmt.Sprintf("{%d}", id)
	}
	return "{}"
}

func (s *SQLUpstreamSink) UpsertAsset(ctx context.Context, taskID string, companyID int64, r NormalizedResult) error {
	if s == nil || s.db == nil {
		return nil
	}
	assetType, _ := r.Data["asset_type"].(string)
	domain, _ := r.Data["domain"].(string)
	if domain == "" {
		domain, _ = r.Data["host"].(string)
	}
	domain = NormalizeHost(domain)
	if domain == "" {
		return nil
	}
	root := domain
	if rd, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		root = rd
	}
	switch assetType {
	case "ip":
		_, err := s.db.ExecContext(ctx, `
INSERT INTO assets(type, ip, task_ids, company_id, company_source)
VALUES ('ip', $1, $2::bigint[], NULLIF($3,0), 'scope')
ON CONFLICT DO NOTHING`, domain, taskIDsLiteral(taskID), companyID)
		return err
	case "root_domain":
		_, err := s.db.ExecContext(ctx, `
INSERT INTO assets(type, domain, task_ids, company_id, company_source)
VALUES ('root_domain', $1, $2::bigint[], NULLIF($3,0), 'scope')
ON CONFLICT DO NOTHING`, root, taskIDsLiteral(taskID), companyID)
		return err
	default:
		_, err := s.db.ExecContext(ctx, `
INSERT INTO assets(type, domain, root_domain, task_ids, company_id, company_source)
VALUES ('subdomain', $1, $2, $3::bigint[], NULLIF($4,0), 'scope')
ON CONFLICT DO NOTHING`, domain, root, taskIDsLiteral(taskID), companyID)
		return err
	}
}

func (s *SQLUpstreamSink) UpsertEndpoint(ctx context.Context, taskID string, companyID int64, r NormalizedResult) error {
	if s == nil || s.db == nil {
		return nil
	}
	rawURL, _ := r.Data["url"].(string)
	host, _ := r.Data["host"].(string)
	method, _ := r.Data["method"].(string)
	if method == "" {
		method = "GET"
	}
	if rawURL == "" {
		return nil
	}
	root := host
	if rd, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		root = rd
	}
	if r.Type == "param" {
		name, _ := r.Data["param"].(string)
		loc, _ := r.Data["location"].(string)
		if name == "" {
			return nil
		}
		if loc == "" {
			loc = "query"
		}
		paramJSON, _ := json.Marshal([]map[string]any{{"location": loc, "name": name, "type": "string"}})
		// Store as a one-element jsonb array element.
		elem := string(paramJSON)
		elem = strings.TrimSuffix(strings.TrimPrefix(elem, "["), "]")
		res, err := s.db.ExecContext(ctx, `
UPDATE assets SET params = params || ARRAY[$1::jsonb], last_seen = now()
WHERE type='endpoint' AND url=$2 AND method=$3`, elem, rawURL, method)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			return nil
		}
		_, err = s.db.ExecContext(ctx, `
INSERT INTO assets(type, url, method, domain, root_domain, params, task_ids, company_id, company_source)
VALUES ('endpoint', $1, $2, $3, $4, ARRAY[$5::jsonb], $6::bigint[], NULLIF($7,0), 'scope')
ON CONFLICT DO NOTHING`, rawURL, method, host, root, elem, taskIDsLiteral(taskID), companyID)
		return err
	}
	var status any
	if v, ok := r.Data["status_code"]; ok {
		status = v
	}
	title, _ := r.Data["title"].(string)
	_, err := s.db.ExecContext(ctx, `
INSERT INTO assets(type, url, method, domain, root_domain, task_ids, company_id, company_source, status_code, page_title)
VALUES ('endpoint', $1, $2, $3, $4, $5::bigint[], NULLIF($6,0), 'scope', $7, $8)
ON CONFLICT DO NOTHING`, rawURL, method, host, root, taskIDsLiteral(taskID), companyID, status, title)
	return err
}

// AddFact is a best-effort hook for exploration_nodes; without an explicit
// exploration id we intentionally do not invent one.
func (s *SQLUpstreamSink) AddFact(context.Context, string, int64, NormalizedResult) error {
	return nil
}
