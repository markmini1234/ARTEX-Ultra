package ext

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

type fakeExecer struct {
	queries []string
	err     error
}

func (f *fakeExecer) ExecContext(_ context.Context, query string, _ ...any) (sql.Result, error) {
	f.queries = append(f.queries, query)
	return nil, f.err
}

func TestSchemaContainsExpectedTables(t *testing.T) {
	for _, table := range []string{
		"ext_settings",
		"ext_events",
		"ext_executor_profiles",
		"ext_executor_runs",
		"ext_executor_messages",
		"ext_graph_hints",
		"ext_graph_validations",
		"ext_graph_finding_evidence",
		"ext_graph_seed_intents",
		"ext_graph_routes",
		"ext_evidence_validations",
		"ext_curation_fingerprints",
		"ext_curation_retests",
		"ext_intel_candidates",
		"ext_policy_rules",
		"ext_policy_limits",
		"ext_policy_caps",
		"ext_policy_events",
		"ext_catalog_profiles",
		"ext_audit_exports",
		"ext_recon_jobs",
		"ext_recon_runs",
		"ext_recon_results",
		"ext_recon_proxies",
		"ext_recon_profiles",
		"ext_recon_wordlists",
		"ext_interop_runs",
		"ext_interop_records",
		"ext_interop_findings",
		"ext_interop_pente_links",
	} {
		if !strings.Contains(SchemaSQL, "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("schema missing idempotent table %s", table)
		}
	}
	if strings.Contains(SchemaSQL, "CREATE TABLE ext_") {
		t.Fatal("schema has a non-idempotent CREATE TABLE")
	}
}

func TestApplySchemaUsesExecContext(t *testing.T) {
	f := &fakeExecer{}
	if err := ApplySchema(context.Background(), f); err != nil {
		t.Fatalf("ApplySchema: %v", err)
	}
	if len(f.queries) != 1 || f.queries[0] != SchemaSQL {
		t.Fatalf("expected schema SQL to be executed once, got %d queries", len(f.queries))
	}
}
