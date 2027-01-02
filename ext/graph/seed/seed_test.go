package seed

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

type fakeStore struct {
	existing []ExistingNode
	nextID   int64
	ledger   map[string]int64
	inserted []IntentRecord
	payloads map[int64]string
}

func newFakeStore() *fakeStore {
	return &fakeStore{nextID: 100, ledger: map[string]int64{}, payloads: map[int64]string{}}
}

func (f *fakeStore) LoadExistingIntents(_ context.Context, _ int64) ([]ExistingNode, error) {
	return append([]ExistingNode(nil), f.existing...), nil
}

func (f *fakeStore) InsertSeedIntent(_ context.Context, _ int64, rec IntentRecord) (int64, bool, int64, error) {
	if id, ok := f.ledger[rec.Key]; ok {
		return 0, false, id, nil
	}
	norm := strings.Join(strings.Fields(strings.ToLower(rec.Summary)), " ")
	for _, ex := range f.existing {
		if ex.SeedKey == rec.Key || strings.Join(strings.Fields(strings.ToLower(ex.Summary)), " ") == norm {
			return 0, false, ex.ID, nil
		}
	}
	f.nextID++
	f.ledger[rec.Key] = f.nextID
	f.inserted = append(f.inserted, rec)
	f.payloads[f.nextID] = string(rec.MarshalPayload())
	f.existing = append(f.existing, ExistingNode{ID: f.nextID, Kind: "intent", State: "open", Summary: rec.Summary, SeedKey: rec.Key})
	return f.nextID, true, 0, nil
}

func TestDefaultFamiliesAndDeterministicPlan(t *testing.T) {
	fams := DefaultFamilies()
	if len(fams) < 8 {
		t.Fatalf("expected weakness families, got %d", len(fams))
	}
	for _, f := range fams {
		if f.Key == "" || f.Label == "" || f.OWASP == "" || f.Priority <= 0 || !strings.Contains(f.Summary, "%s") {
			t.Fatalf("bad family: %+v", f)
		}
	}
	surfaces := []Surface{
		{Key: "asset:1", Kind: "asset", Label: "app.example.com", AssetID: 1, Target: "https://app.example.com"},
		{Key: "endpoint:2", Kind: "endpoint", Label: "GET /api/users", AssetID: 2, Target: "GET /api/users"},
		{Key: "route:POST:/login", Kind: "route", Method: "POST", Path: "/login", AssetID: 3, Target: "POST /login"},
	}
	// Duplicate surface should collapse.
	surfaces = append(surfaces, Surface{Key: "asset:1", Kind: "asset", Label: "dup"})
	req := Request{ExplorationID: 7, Surfaces: surfaces}
	p1 := Plan(req)
	p2 := Plan(req)
	if len(p1) == 0 || len(p1) != len(p2) {
		t.Fatalf("plan not deterministic: %d vs %d", len(p1), len(p2))
	}
	for i := range p1 {
		if p1[i].Key != p2[i].Key || p1[i].Summary != p2[i].Summary || p1[i].Priority != p2[i].Priority {
			t.Fatalf("plan changed at %d: %+v vs %+v", i, p1[i], p2[i])
		}
		if i > 0 && p1[i-1].Priority < p1[i].Priority {
			t.Fatalf("plan not priority sorted at %d: %d < %d", i, p1[i-1].Priority, p1[i].Priority)
		}
	}
	// Route surfaces get a priority bump over assets for the same family.
	assetAuthz, routeAuthz := 0, 0
	for _, r := range p1 {
		if r.Family == "authz" && r.SurfaceKey == "asset:1" {
			assetAuthz = r.Priority
		}
		if r.Family == "authz" && r.SurfaceKey == "route:POST:/login" {
			routeAuthz = r.Priority
		}
	}
	if routeAuthz <= assetAuthz || assetAuthz == 0 {
		t.Fatalf("route priority bump missing: asset=%d route=%d", assetAuthz, routeAuthz)
	}
	// Family filter + applicable kind filter (service not applicable to route).
	filtered := Plan(Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"service"}})
	for _, r := range filtered {
		if r.SurfaceKind == "route" {
			t.Fatalf("service family should not apply to route: %+v", r)
		}
	}
	if len(filtered) == 0 {
		t.Fatal("expected service intents for applicable surfaces")
	}
	// Payload contains deterministic metadata.
	raw, _ := json.Marshal(p1[0].Payload())
	for _, want := range []string{"seed_key", "family", "owasp", "surface_key", "source"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("payload missing %s: %s", want, raw)
		}
	}
}

func TestRunSeedsIdempotentlyAndDedupesExisting(t *testing.T) {
	store := newFakeStore()
	// Legacy existing intent with matching summary but no seed key.
	surfaces := []Surface{{Key: "asset:1", Kind: "asset", Label: "app.example.com", AssetID: 1, Target: "app.example.com"}}
	plan := Plan(Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"authz"}})
	if len(plan) != 1 {
		t.Fatalf("expected 1 planned intent, got %d", len(plan))
	}
	store.existing = append(store.existing, ExistingNode{ID: 42, Kind: "intent", State: "open", Summary: plan[0].Summary})
	svc := NewService(store)
	res, err := svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"authz"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.CreatedCount != 0 || res.SkippedCount != 1 || res.Skipped[0].ExistingNodeID != 42 {
		t.Fatalf("summary dedupe failed: %+v", res)
	}
	// Remove legacy node; seed once (created), then again (all deduped by seed_key).
	store.existing = nil
	res, err = svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"authz", "injection"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.CreatedCount != 2 || len(store.inserted) != 2 {
		t.Fatalf("first run should create 2: %+v", res)
	}
	firstIDs := map[string]int64{}
	for _, it := range res.Created {
		firstIDs[it.Key] = it.NodeID
	}
	res2, err := svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"authz", "injection"}})
	if err != nil {
		t.Fatal(err)
	}
	if res2.CreatedCount != 0 || res2.SkippedCount != 2 || len(store.inserted) != 2 {
		t.Fatalf("second run must be idempotent: %+v inserted=%d", res2, len(store.inserted))
	}
	for _, it := range res2.Skipped {
		if it.NodeID != firstIDs[it.Key] || !it.Deduped {
			t.Fatalf("dedupe should return existing node id: %+v", it)
		}
	}
	// New surface after recon only seeds the delta.
	surfaces = append(surfaces, Surface{Key: "asset:2", Kind: "asset", Label: "api.example.com", AssetID: 2, Target: "api.example.com"})
	res3, err := svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces, Families: []string{"authz", "injection"}})
	if err != nil {
		t.Fatal(err)
	}
	if res3.CreatedCount != 2 || res3.SkippedCount != 2 {
		t.Fatalf("delta seeding expected 2 created / 2 skipped: %+v", res3)
	}
	// A dropped (state=deleted) intent stays deduped (never resurrected).
	for i := range store.existing {
		if store.existing[i].Summary == plan[0].Summary {
			store.existing[i].State = "deleted"
		}
	}
	delete(store.ledger, plan[0].Key)
	res4, err := svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces[:1], Families: []string{"authz"}})
	if err != nil {
		t.Fatal(err)
	}
	if res4.CreatedCount != 0 || res4.SkippedCount != 1 || !res4.Skipped[0].Deduped {
		t.Fatalf("dropped node must stay deduped: %+v", res4)
	}
}

func TestDryRunAndValidation(t *testing.T) {
	store := newFakeStore()
	svc := NewService(store)
	surfaces := []Surface{{Key: "asset:1", Kind: "asset", Label: "x", AssetID: 1, Target: "x"}}
	res, err := svc.Run(context.Background(), Request{ExplorationID: 7, Surfaces: surfaces, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.inserted) != 0 || res.CreatedCount == 0 || !res.DryRun {
		t.Fatalf("dry run should not persist: %+v inserted=%d", res, len(store.inserted))
	}
	if _, err := svc.Run(context.Background(), Request{Surfaces: surfaces}); err == nil {
		t.Fatal("missing exploration id should error")
	}
	if res.TotalPlanned != res.CreatedCount+res.SkippedCount {
		t.Fatalf("total planned mismatch: %+v", res)
	}
	if len(Plan(Request{ExplorationID: 1, Surfaces: nil})) != 0 {
		t.Fatal("empty surfaces should plan nothing")
	}
	// NormalizeSurfaces fills keys/targets/labels deterministically.
	ns := NormalizeSurfaces([]Surface{
		{Kind: "", Label: "site", URL: "https://a/", Target: "site"},
		{Kind: "route", Method: "get", Path: "/x"},
		{Kind: "asset", AssetID: 5},
	})
	if len(ns) != 3 {
		t.Fatalf("normalize count=%d: %+v", len(ns), ns)
	}
	keys := fmt.Sprintf("%s|%s|%s", ns[0].Key, ns[1].Key, ns[2].Key)
	if !strings.Contains(keys, "asset:5") || !strings.Contains(keys, "route:GET:/x") {
		t.Fatalf("unexpected normalized keys: %s", keys)
	}
}
