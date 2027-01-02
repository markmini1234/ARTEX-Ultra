package pente

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

// PenteFinding is the pente-compatible finding representation exported from
// ARTEX (columns follow pente's findings/v_vulns shape).
type PenteFinding struct {
	RecordType        string   `json:"record_type,omitempty"`
	UUID              string   `json:"uuid"`
	SourceID          int64    `json:"source_id,omitempty"`
	Target            string   `json:"target"`
	Title             string   `json:"title"`
	VulnType          string   `json:"vuln_type"`
	Severity          string   `json:"severity"`
	Status            string   `json:"status"`
	Endpoint          string   `json:"endpoint,omitempty"`
	Method            string   `json:"method,omitempty"`
	CVSSScore         *float64 `json:"cvss_score,omitempty"`
	ImpactSummary     string   `json:"impact_summary,omitempty"`
	PrerequisiteGates string   `json:"prerequisite_gates,omitempty"`
	TriageVerdict     string   `json:"triage_verdict,omitempty"`
	GateClass         string   `json:"gate_class,omitempty"`
	CreatedAt         string   `json:"created_at,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
	ArtexStatus       string   `json:"artex_status,omitempty"`
	RawHTTPRequest    string   `json:"raw_http_request,omitempty"`
	RawHTTPResponse   string   `json:"raw_http_response,omitempty"`
	ReproductionSteps string   `json:"reproduction_steps,omitempty"`
	PocURI            string   `json:"poc_uri,omitempty"`
}

// PenteDeadEnd is the pente-compatible dead_end representation exported from
// ARTEX abandoned/blocked/exhausted intents.
type PenteDeadEnd struct {
	RecordType      string `json:"record_type,omitempty"`
	UUID            string `json:"uuid"`
	SourceID        int64  `json:"source_id,omitempty"`
	Target          string `json:"target"`
	VectorAttempted string `json:"vector_attempted"`
	Endpoint        string `json:"endpoint,omitempty"`
	TestPayloads    string `json:"test_payloads,omitempty"`
	FailureReason   string `json:"failure_reason"`
	WhyKilled       string `json:"why_killed,omitempty"`
	AgentName       string `json:"agent_name,omitempty"`
	CreatedAt       string `json:"created_at,omitempty"`
}

// ExportBundle is the JSON export document.
type ExportBundle struct {
	Schema      string         `json:"schema"`
	GeneratedAt time.Time      `json:"generated_at"`
	Target      string         `json:"target,omitempty"`
	Findings    []PenteFinding `json:"findings"`
	DeadEnds    []PenteDeadEnd `json:"dead_ends"`
}

// Find  penteFindingID returns deterministic UUIDs for idempotent pente upserts.
func FindingUUID(id int64) string { return fmt.Sprintf("artex-finding-%d", id) }
func DeadEndUUID(id int64) string { return fmt.Sprintf("artex-deadend-%d", id) }

var artexToPenteSeverity = map[string]string{
	"critical": "Critical", "high": "High", "medium": "Medium",
	"low": "Low", "info": "Informational", "informational": "Informational",
}

var artexToPenteStatus = map[string]string{
	"pending": "candidate", "in_progress": "triaged", "confirmed": "verified",
	"resolved": "submitted", "fixed": "submitted", "false_positive": "rejected",
	"ignored": "rejected", "duplicate": "rejected", "risk_accepted": "triaged",
}

func normalizeSeverityToPente(s string) string {
	if v, ok := artexToPenteSeverity[strings.ToLower(strings.TrimSpace(s))]; ok {
		return v
	}
	return "Informational"
}

func normalizeStatusToPente(s string) string {
	if v, ok := artexToPenteStatus[strings.ToLower(strings.TrimSpace(s))]; ok {
		return v
	}
	return "candidate"
}

// ReadARTEX reads findings and dead-end intents from ARTEX PostgreSQL.
func ReadARTEX(ctx context.Context, db *sql.DB, target string) (*ExportBundle, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if db == nil {
		return nil, errors.New("pente export: database handle is required")
	}
	bundle := &ExportBundle{
		Schema:      "artex.interop.pente.export.v1",
		GeneratedAt: time.Now().UTC(),
		Target:      strings.TrimSpace(target),
		Findings:    []PenteFinding{},
		DeadEnds:    []PenteDeadEnd{},
	}
	findings, err := readArtexFindings(ctx, db, bundle.Target)
	if err != nil {
		return nil, err
	}
	bundle.Findings = findings

	deadEnds, err := readArtexDeadEnds(ctx, db, bundle.Target)
	if err != nil {
		return nil, err
	}
	bundle.DeadEnds = deadEnds
	return bundle, nil
}

func readArtexFindings(ctx context.Context, db *sql.DB, target string) ([]PenteFinding, error) {
	baseQuery := `
SELECT f.id, f.task_id, COALESCE(f.vulnclass,''), COALESCE(f.name,''), COALESCE(f.severity,''),
       COALESCE(f.summary,''), COALESCE(f.evidence,''), COALESCE(f.status,'pending'),
       COALESCE(f.report,''), COALESCE(f.created_at, now()), COALESCE(f.asset_ids,'[]'::jsonb)::text,
       COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(t.goal,'')
FROM findings f
LEFT JOIN tasks t ON t.id = f.task_id`
	var args []any
	where := ""
	if target != "" {
		pat := "%" + strings.ToLower(target) + "%"
		where = ` WHERE (
			lower(COALESCE(f.name,'')) LIKE $1 OR lower(COALESCE(f.vulnclass,'')) LIKE $1 OR
			lower(COALESCE(f.summary,'')) LIKE $1 OR lower(COALESCE(f.evidence,'')) LIKE $1 OR
			lower(COALESCE(f.report,'')) LIKE $1 OR lower(COALESCE(t.name,'')) LIKE $1 OR
			lower(COALESCE(t.description,'')) LIKE $1 OR lower(COALESCE(t.goal,'')) LIKE $1
		)`
		args = append(args, pat)
	}
	q := baseQuery + where + ` ORDER BY CASE lower(COALESCE(f.severity,'')) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.id DESC`
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("pente export: query findings: %w", err)
	}
	defer rows.Close()
	var out []PenteFinding
	for rows.Next() {
		var pf PenteFinding
		var sourceID int64
		var taskID sql.NullInt64
		var vulnclass, name, severity, summary, evidence, status, report, createdAt, assetIDs string
		var taskName, taskDesc, taskGoal string
		if err := rows.Scan(&sourceID, &taskID, &vulnclass, &name, &severity, &summary, &evidence,
			&status, &report, &createdAt, &assetIDs, &taskName, &taskDesc, &taskGoal); err != nil {
			return nil, fmt.Errorf("pente export: scan finding: %w", err)
		}
		pf = PenteFinding{
			UUID:              FindingUUID(sourceID),
			SourceID:          sourceID,
			Target:            firstNonEmpty(taskName, taskDesc, taskGoal, extractReportField(report, "Engagement"), extractReportField(report, "Endpoint"), "artex"),
			Title:             firstNonEmpty(name, vulnclass, fmt.Sprintf("finding-%d", sourceID)),
			VulnType:          firstNonEmpty(vulnclass, name, "unknown"),
			Severity:          normalizeSeverityToPente(severity),
			Status:            normalizeStatusToPente(status),
			Endpoint:          firstNonEmpty(extractReportField(report, "Endpoint"), extractRequestEndpoint(report)),
			Method:            firstNonEmpty(extractRequestMethod(report), "GET"),
			ImpactSummary:     firstNonEmpty(summary, extractReportField(report, "Impact"), evidence),
			TriageVerdict:     status,
			CreatedAt:         createdAt,
			UpdatedAt:         createdAt,
			ArtexStatus:       status,
			RawHTTPRequest:    extractReportBlock(report, "Request"),
			RawHTTPResponse:   extractReportBlock(report, "Response"),
			ReproductionSteps: extractReportSection(report, "Steps to reproduce"),
			PocURI:            extractReportSection(report, "Proof of Concept"),
		}
		if target != "" {
			// Preserve the caller's target when matching via task metadata.
			pf.Target = targetForPente(target, pf.Target)
		}
		out = append(out, pf)
	}
	return out, rows.Err()
}

func readArtexDeadEnds(ctx context.Context, db *sql.DB, target string) ([]PenteDeadEnd, error) {
	q := `
SELECT n.id, COALESCE(n.payload->>'title', n.payload->>'summary', n.payload->>'text', ''),
       COALESCE(n.payload->>'endpoint', n.payload->>'url', n.payload->>'route', ''),
       COALESCE(n.payload->>'test_payloads', n.payload->>'payloads', ''),
       COALESCE(n.delete_reason, n.blocked_reason, n.payload->>'failure_reason', n.payload->>'reason', ''),
       COALESCE(n.payload->>'why_killed', ''),
       COALESCE(n.owner, n.origin, ''),
       COALESCE(n.created_at, now()),
       COALESCE(n.payload->>'vector', n.payload->>'vector_attempted', ''),
       COALESCE(n.payload::text, '{}'),
       COALESCE(e.goal, ''), COALESCE(t.name, ''), COALESCE(t.description, '')
FROM exploration_nodes n
JOIN explorations e ON e.id = n.exploration_id
LEFT JOIN tasks t ON t.exploration_id = e.id
WHERE n.kind = 'intent' AND n.state IN ('blocked','exhausted','stopped','deleted')`
	var args []any
	if target != "" {
		pat := "%" + strings.ToLower(target) + "%"
		q += ` AND (
			lower(COALESCE(e.goal,'')) LIKE $1 OR lower(COALESCE(e.description,'')) LIKE $1 OR
			lower(COALESCE(t.name,'')) LIKE $1 OR lower(COALESCE(t.description,'')) LIKE $1 OR
			lower(COALESCE(n.payload::text,'')) LIKE $1
		)`
		args = append(args, pat)
	}
	q += ` ORDER BY n.id DESC`
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("pente export: query dead ends: %w", err)
	}
	defer rows.Close()
	var out []PenteDeadEnd
	for rows.Next() {
		var d PenteDeadEnd
		var id int64
		var title, endpoint, testPayloads, failure, why, agent, createdAt, vector, payload, goal, taskName, taskDesc string
		if err := rows.Scan(&id, &title, &endpoint, &testPayloads, &failure, &why, &agent,
			&createdAt, &vector, &payload, &goal, &taskName, &taskDesc); err != nil {
			return nil, fmt.Errorf("pente export: scan dead end: %w", err)
		}
		d = PenteDeadEnd{
			UUID:            DeadEndUUID(id),
			SourceID:        id,
			Target:          firstNonEmpty(taskName, taskDesc, goal, "artex"),
			VectorAttempted: firstNonEmpty(vector, title, fmt.Sprintf("intent-%d", id)),
			Endpoint:        endpoint,
			TestPayloads:    testPayloads,
			FailureReason:   firstNonEmpty(failure, title, "intent ended without success"),
			WhyKilled:       why,
			AgentName:       agent,
			CreatedAt:       createdAt,
		}
		if target != "" {
			d.Target = targetForPente(target, d.Target)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func targetForPente(requested, derived string) string {
	requested = strings.TrimSpace(strings.ToLower(requested))
	if requested == "" {
		return derived
	}
	return requested
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// extractReportField finds lines like "- **Endpoint:** `...`" or "**Endpoint:** ...".
func extractReportField(report, field string) string {
	lines := strings.Split(report, "\n")
	prefixes := []string{"- **" + field + ":**", "**" + field + ":**", field + ":"}
	for _, line := range lines {
		for _, p := range prefixes {
			if idx := strings.Index(line, p); idx >= 0 {
				v := strings.TrimSpace(line[idx+len(p):])
				v = strings.Trim(v, "`* ")
				if v != "" {
					return v
				}
			}
		}
	}
	return ""
}

func extractReportSection(report, heading string) string {
	marker := "## " + heading
	idx := strings.Index(report, marker)
	if idx < 0 {
		return ""
	}
	rest := report[idx+len(marker):]
	if end := strings.Index(rest, "\n## "); end >= 0 {
		rest = rest[:end]
	}
	return strings.TrimSpace(rest)
}

func extractReportBlock(report, heading string) string {
	sec := extractReportSection(report, heading)
	if sec == "" {
		return ""
	}
	if start := strings.Index(sec, "```"); start >= 0 {
		after := sec[start+3:]
		if nl := strings.IndexByte(after, '\n'); nl >= 0 {
			after = after[nl+1:]
		}
		if end := strings.Index(after, "```"); end >= 0 {
			return strings.TrimRight(after[:end], "\n")
		}
	}
	return sec
}

func extractRequestEndpoint(report string) string {
	req := extractReportBlock(report, "Request")
	if req == "" {
		return ""
	}
	line := strings.SplitN(strings.ReplaceAll(req, "\r\n", "\n"), "\n", 2)[0]
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		return parts[1]
	}
	return ""
}

func extractRequestMethod(report string) string {
	req := extractReportBlock(report, "Request")
	if req == "" {
		return ""
	}
	line := strings.SplitN(strings.ReplaceAll(req, "\r\n", "\n"), "\n", 2)[0]
	parts := strings.Fields(line)
	if len(parts) >= 1 {
		return strings.ToUpper(parts[0])
	}
	return ""
}

// WriteNDJSON renders the bundle as NDJSON with one record per line.
func WriteNDJSON(w interface{ Write([]byte) (int, error) }, b *ExportBundle) error {
	enc := json.NewEncoder(w)
	for _, f := range b.Findings {
		f.RecordType = "finding"
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	for _, d := range b.DeadEnds {
		d.RecordType = "dead_end"
		if err := enc.Encode(d); err != nil {
			return err
		}
	}
	return nil
}

// NDJSONBytes renders the bundle as NDJSON.
func NDJSONBytes(b *ExportBundle) ([]byte, error) {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	for _, f := range b.Findings {
		f.RecordType = "finding"
		if err := enc.Encode(f); err != nil {
			return nil, err
		}
	}
	for _, d := range b.DeadEnds {
		d.RecordType = "dead_end"
		if err := enc.Encode(d); err != nil {
			return nil, err
		}
	}
	return []byte(buf.String()), nil
}

// WriteSQLite writes findings and dead-ends into an existing pente-compatible
// SQLite DB path, idempotently by deterministic UUID. It refuses protected
// replica paths and requires the target file to already exist.
func WriteSQLite(ctx context.Context, path string, bundle *ExportBundle) (int, int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return 0, 0, errors.New("pente export: writable pente db path is required")
	}
	if IsProtectedPath(path) {
		return 0, 0, fmt.Errorf("pente export: refusing to modify protected pente replica %q; provide an explicit writable path", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	st, err := os.Stat(abs)
	if err != nil {
		return 0, 0, fmt.Errorf("pente export: pente db %s must exist and be writable: %w", abs, err)
	}
	if st.IsDir() {
		return 0, 0, fmt.Errorf("pente export: %s is a directory", abs)
	}
	db, err := sql.Open("sqlite", "file:"+abs+"?mode=rw&_pragma=busy_timeout(5000)")
	if err != nil {
		return 0, 0, err
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return 0, 0, fmt.Errorf("pente export: open %s: %w", abs, err)
	}
	hasFindings, err := sqliteHasTable(ctx, db, "findings")
	if err != nil {
		return 0, 0, err
	}
	hasDeadEnds, err := sqliteHasTable(ctx, db, "dead_ends")
	if err != nil {
		return 0, 0, err
	}
	if !hasFindings || !hasDeadEnds {
		return 0, 0, fmt.Errorf("pente export: %s is not a pente database (findings=%v dead_ends=%v)", abs, hasFindings, hasDeadEnds)
	}
	findingCols, err := sqliteColumns(ctx, db, "findings")
	if err != nil {
		return 0, 0, err
	}
	deadCols, err := sqliteColumns(ctx, db, "dead_ends")
	if err != nil {
		return 0, 0, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	nFindings := 0
	for _, f := range bundle.Findings {
		if err := upsertSQLiteFinding(ctx, tx, findingCols, f); err != nil {
			return 0, 0, fmt.Errorf("pente export: finding %s: %w", f.UUID, err)
		}
		nFindings++
	}
	nDead := 0
	for _, d := range bundle.DeadEnds {
		if err := upsertSQLiteDeadEnd(ctx, tx, deadCols, d); err != nil {
			return 0, 0, fmt.Errorf("pente export: dead_end %s: %w", d.UUID, err)
		}
		nDead++
	}
	if err := tx.Commit(); err != nil {
		return 0, 0, err
	}
	return nFindings, nDead, nil
}

func sqliteHasTable(ctx context.Context, db *sql.DB, table string) (bool, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&n)
	return n > 0, err
}

func sqliteColumns(ctx context.Context, db *sql.DB, table string) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info("`+strings.ReplaceAll(table, `"`, `""`)+`")`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, typ string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[strings.ToLower(name)] = true
	}
	return cols, rows.Err()
}

func upsertSQLiteFinding(ctx context.Context, tx *sql.Tx, cols map[string]bool, f PenteFinding) error {
	values := map[string]any{
		"uuid": f.UUID, "target": f.Target, "title": f.Title, "vuln_type": f.VulnType,
		"severity": f.Severity, "status": f.Status, "endpoint": f.Endpoint, "method": f.Method,
		"impact_summary": f.ImpactSummary, "prerequisite_gates": f.PrerequisiteGates,
		"triage_verdict": f.TriageVerdict, "gate_class": f.GateClass,
		"created_at": f.CreatedAt, "updated_at": f.UpdatedAt,
	}
	var existingID int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE uuid=?`, f.UUID).Scan(&existingID)
	switch {
	case err == nil:
		var sets []string
		var args []any
		for col, val := range values {
			if col == "uuid" || !cols[col] {
				continue
			}
			if val == "" && col != "target" && col != "title" && col != "vuln_type" && col != "severity" && col != "status" {
				continue
			}
			sets = append(sets, quoteIdent(col)+"=?")
			args = append(args, val)
		}
		if len(sets) == 0 {
			return nil
		}
		args = append(args, existingID)
		_, err = tx.ExecContext(ctx, `UPDATE findings SET `+strings.Join(sets, ", ")+` WHERE id=?`, args...)
		return err
	case errors.Is(err, sql.ErrNoRows):
		var names []string
		var ph []string
		var args []any
		for col, val := range values {
			if !cols[col] {
				continue
			}
			names = append(names, quoteIdent(col))
			ph = append(ph, "?")
			args = append(args, val)
		}
		if len(names) == 0 {
			return errors.New("findings table has no compatible columns")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO findings(`+strings.Join(names, ",")+`) VALUES (`+strings.Join(ph, ",")+`)`, args...)
		return err
	default:
		return err
	}
}

func upsertSQLiteDeadEnd(ctx context.Context, tx *sql.Tx, cols map[string]bool, d PenteDeadEnd) error {
	values := map[string]any{
		"uuid": d.UUID, "target": d.Target, "vector_attempted": d.VectorAttempted,
		"endpoint": d.Endpoint, "test_payloads": d.TestPayloads,
		"failure_reason": d.FailureReason, "why_killed": d.WhyKilled,
		"agent_name": d.AgentName, "created_at": d.CreatedAt,
	}
	var existingID int64
	err := tx.QueryRowContext(ctx, `SELECT id FROM dead_ends WHERE uuid=?`, d.UUID).Scan(&existingID)
	switch {
	case err == nil:
		var sets []string
		var args []any
		for col, val := range values {
			if col == "uuid" || !cols[col] {
				continue
			}
			if val == "" && col != "target" && col != "vector_attempted" && col != "failure_reason" {
				continue
			}
			sets = append(sets, quoteIdent(col)+"=?")
			args = append(args, val)
		}
		if len(sets) == 0 {
			return nil
		}
		args = append(args, existingID)
		_, err = tx.ExecContext(ctx, `UPDATE dead_ends SET `+strings.Join(sets, ", ")+` WHERE id=?`, args...)
		return err
	case errors.Is(err, sql.ErrNoRows):
		var names []string
		var ph []string
		var args []any
		for col, val := range values {
			if !cols[col] {
				continue
			}
			names = append(names, quoteIdent(col))
			ph = append(ph, "?")
			args = append(args, val)
		}
		if len(names) == 0 {
			return errors.New("dead_ends table has no compatible columns")
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO dead_ends(`+strings.Join(names, ",")+`) VALUES (`+strings.Join(ph, ",")+`)`, args...)
		return err
	default:
		return err
	}
}

// RecordPenteLinks stores export mappings in ext_interop_pente_links when an
// ARTEX PostgreSQL handle is available. Failures are best-effort (non-fatal).
func RecordPenteLinks(ctx context.Context, db *sql.DB, penteDB, target string, bundle *ExportBundle) error {
	if db == nil || bundle == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	for _, f := range bundle.Findings {
		meta, _ := json.Marshal(map[string]any{"title": f.Title, "severity": f.Severity, "status": f.Status, "target": f.Target})
		if _, err := tx.ExecContext(ctx, `
INSERT INTO ext_interop_pente_links(artex_kind, artex_id, pente_db, pente_target, pente_table, pente_id, direction, metadata)
VALUES ('finding', $1, $2, $3, 'findings', $4, 'export', $5::jsonb)
ON CONFLICT (artex_kind, artex_id, pente_db, pente_table, pente_id) DO UPDATE SET
    pente_target = EXCLUDED.pente_target,
    metadata = EXCLUDED.metadata,
    updated_at = now()`,
			f.SourceID, penteDB, firstNonEmpty(target, f.Target), f.UUID, string(meta)); err != nil {
			return err
		}
	}
	for _, d := range bundle.DeadEnds {
		meta, _ := json.Marshal(map[string]any{"vector": d.VectorAttempted, "failure_reason": d.FailureReason, "target": d.Target})
		if _, err := tx.ExecContext(ctx, `
INSERT INTO ext_interop_pente_links(artex_kind, artex_id, pente_db, pente_target, pente_table, pente_id, direction, metadata)
VALUES ('dead_end', $1, $2, $3, 'dead_ends', $4, 'export', $5::jsonb)
ON CONFLICT (artex_kind, artex_id, pente_db, pente_table, pente_id) DO UPDATE SET
    pente_target = EXCLUDED.pente_target,
    metadata = EXCLUDED.metadata,
    updated_at = now()`,
			d.SourceID, penteDB, firstNonEmpty(target, d.Target), d.UUID, string(meta)); err != nil {
			return err
		}
	}
	return tx.Commit()
}
