package browser

import (
	"context"
	"database/sql"
	"strings"
	"testing"
)

type schemaFakeExecer struct {
	queries []string
}

func (f *schemaFakeExecer) ExecContext(_ context.Context, q string, _ ...any) (sql.Result, error) {
	f.queries = append(f.queries, q)
	return nil, nil
}

func TestBrowserSchemaIdempotentTablesAndFlags(t *testing.T) {
	for _, table := range []string{
		"ext_browser_profiles",
		"ext_browser_sessions",
	} {
		if !strings.Contains(SchemaSQL, "CREATE TABLE IF NOT EXISTS "+table) {
			t.Fatalf("schema missing idempotent table %s", table)
		}
	}
	if strings.Contains(SchemaSQL, "CREATE TABLE ext_") {
		t.Fatal("schema contains non-idempotent CREATE TABLE")
	}
	for _, field := range []string{
		"user_agent", "viewport_width", "viewport_height", "locale", "timezone",
		"proxy_mode", "proxy_ref", "stealth_flags", "fingerprint", "storage_dir",
		"cookie_dir", "labels", "enabled",
	} {
		if !strings.Contains(SchemaSQL, field) {
			t.Fatalf("schema missing column %s", field)
		}
	}
	if !strings.Contains(SchemaSQL, "ext.browser.enabled") || !strings.Contains(SchemaSQL, "ext.browser.tools.enabled") {
		t.Fatal("schema missing default-off browser flags")
	}
	f := &schemaFakeExecer{}
	if err := EnsureSchema(context.Background(), f); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if len(f.queries) != 1 || f.queries[0] != SchemaSQL {
		t.Fatalf("expected schema SQL executed once, got %d", len(f.queries))
	}
}

func TestMemoryStoreProfileCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryStore()
	p, err := s.UpsertProfile(ctx, Profile{
		Name: "mobile-br", BrowserType: "stealth", UserAgent: "UA", ProxyMode: "residential",
		ProxyRef: "res-1", Labels: []string{"mobile", "br"}, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ID == 0 || p.ViewportWidth != 1280 || p.ViewportHeight != 800 {
		t.Fatalf("defaults not applied: %+v", p)
	}
	if _, err := s.GetProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetProfileByName(ctx, "mobile-br"); err != nil || got.ID != p.ID {
		t.Fatalf("GetProfileByName = %+v err=%v", got, err)
	}
	// Upsert by name updates in place.
	p2, err := s.UpsertProfile(ctx, Profile{Name: "mobile-br", BrowserType: "normal", Enabled: false})
	if err != nil || p2.ID != p.ID {
		t.Fatalf("upsert by name: %+v err=%v", p2, err)
	}
	// Update by id may rename.
	p2.ID = p.ID
	p2.Name = "desktop-eu"
	p2.Enabled = true
	p3, err := s.UpsertProfile(ctx, p2)
	if err != nil || p3.Name != "desktop-eu" || p3.ID != p.ID {
		t.Fatalf("update by id: %+v err=%v", p3, err)
	}
	if _, err := s.GetProfileByName(ctx, "mobile-br"); err != ErrNotFound {
		t.Fatalf("old name should be gone, got %v", err)
	}
	if err := s.DeleteProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteProfile(ctx, p.ID); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound on second delete, got %v", err)
	}
	list, _ := s.ListProfiles(ctx)
	if len(list) != 0 {
		t.Fatalf("expected empty list, got %+v", list)
	}
}
