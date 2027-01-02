package graph

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/ext/graph/seed"
	"github.com/Autumn-27/artex/ext/graph/verify"
)

// --- fakes -----------------------------------------------------------------

type fakeHintStore struct {
	nextID int64
	hints  map[int64]Hint
}

func newFakeHintStore() *fakeHintStore {
	return &fakeHintStore{nextID: 0, hints: map[int64]Hint{}}
}

func (f *fakeHintStore) ListHints(_ context.Context, flt HintFilter) ([]Hint, error) {
	out := []Hint{}
	for _, h := range f.hints {
		if flt.ExplorationID > 0 && h.ExplorationID != flt.ExplorationID {
			continue
		}
		if flt.TaskID > 0 && h.TaskID != flt.TaskID {
			continue
		}
		if flt.NodeID > 0 && h.NodeID != flt.NodeID {
			continue
		}
		if !flt.IncludeDeleted && h.DeletedAt != nil {
			continue
		}
		out = append(out, h)
	}
	return out, nil
}

func (f *fakeHintStore) GetHint(_ context.Context, id int64) (Hint, error) {
	h, ok := f.hints[id]
	if !ok {
		return Hint{}, ErrNotFound
	}
	return h, nil
}

func (f *fakeHintStore) CreateHint(_ context.Context, in HintInput) (Hint, error) {
	f.nextID++
	now := time.Now().UTC()
	h := Hint{
		ID: f.nextID, NodeID: 1000 + f.nextID, ExplorationID: in.ExplorationID, TaskID: in.TaskID,
		Text: in.Text, AssetIDs: in.AssetIDs, Origin: in.Origin, Author: in.Author,
		State: "active", CreatedAt: now, UpdatedAt: now,
	}
	f.hints[h.ID] = h
	return h, nil
}

func (f *fakeHintStore) UpdateHint(_ context.Context, id int64, p HintPatch) (Hint, error) {
	h, ok := f.hints[id]
	if !ok || h.DeletedAt != nil {
		return Hint{}, ErrNotFound
	}
	if p.Text != nil {
		h.Text = *p.Text
	}
	if p.AssetIDs != nil {
		h.AssetIDs = *p.AssetIDs
	}
	if p.Origin != nil {
		h.Origin = *p.Origin
	}
	if p.Author != nil {
		h.Author = *p.Author
	}
	h.UpdatedAt = time.Now().UTC()
	f.hints[id] = h
	return h, nil
}

func (f *fakeHintStore) DeleteHint(_ context.Context, id int64) error {
	h, ok := f.hints[id]
	if !ok || h.DeletedAt != nil {
		return ErrNotFound
	}
	now := time.Now().UTC()
	h.DeletedAt = &now
	h.State = "deleted"
	f.hints[id] = h
	return nil
}

type fakeIntentDropStore struct {
	result IntentDropResult
	err    error
	calls  []IntentDropInput
}

func (f *fakeIntentDropStore) DropIntent(_ context.Context, in IntentDropInput) (IntentDropResult, error) {
	f.calls = append(f.calls, in)
	if f.err != nil {
		return IntentDropResult{}, f.err
	}
	r := f.result
	if r.IntentID == 0 {
		r.IntentID = in.IntentID
	}
	if r.State == "" {
		r.State = "deleted"
	}
	if r.DeleteReason == "" {
		r.DeleteReason = in.Reason
	}
	return r, nil
}

type fakeSeedStore struct {
	existing []seed.ExistingNode
	nextID   int64
	ledger   map[string]int64
}

func (f *fakeSeedStore) LoadExistingIntents(_ context.Context, _ int64) ([]seed.ExistingNode, error) {
	return append([]seed.ExistingNode(nil), f.existing...), nil
}
func (f *fakeSeedStore) InsertSeedIntent(_ context.Context, _ int64, rec seed.IntentRecord) (int64, bool, int64, error) {
	if id, ok := f.ledger[rec.Key]; ok {
		return 0, false, id, nil
	}
	f.nextID++
	f.ledger[rec.Key] = f.nextID
	f.existing = append(f.existing, seed.ExistingNode{ID: f.nextID, Kind: "intent", State: "open", Summary: rec.Summary, SeedKey: rec.Key})
	return f.nextID, true, 0, nil
}

type fakeSurfaceLoader struct{ surfaces []seed.Surface }

func (f fakeSurfaceLoader) LoadSurfaces(context.Context, int64, int64) ([]seed.Surface, error) {
	return f.surfaces, nil
}

func moduleMux(m *Module) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range m.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	return mux
}

func doJSON(t *testing.T, mux http.Handler, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// --- tests -----------------------------------------------------------------

func TestHintsHTTPCRUDWithFakeStore(t *testing.T) {
	store := newFakeHintStore()
	m := NewModule(Options{HintsStore: store})
	mux := moduleMux(m)

	// Validation: missing text / target.
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/hints", map[string]any{"task_id": 1, "text": "  "}); code != 400 {
		t.Fatalf("missing text should 400, got %d", code)
	}
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/hints", map[string]any{"text": "x"}); code != 400 {
		t.Fatalf("missing target should 400, got %d", code)
	}
	// Create.
	code, out := doJSON(t, mux, "POST", "/api/ext/graph/hints", map[string]any{
		"exploration_id": 7, "task_id": 3, "text": "focus auth", "asset_ids": []int{1, 1, 0, 2}, "author": "op",
	})
	if code != 201 {
		t.Fatalf("create hint: %d %v", code, out)
	}
	hint := out["hint"].(map[string]any)
	if hint["origin"] != "operator" || hint["text"] != "focus auth" || hint["state"] != "active" {
		t.Fatalf("unexpected hint: %v", hint)
	}
	ids := hint["asset_ids"].([]any)
	if len(ids) != 2 {
		t.Fatalf("asset ids not normalized/deduped: %v", ids)
	}
	id := int64(hint["id"].(float64))
	// List.
	code, out = doJSON(t, mux, "GET", "/api/ext/graph/hints?exploration_id=7", nil)
	if code != 200 || len(out["hints"].([]any)) != 1 {
		t.Fatalf("list hints: %d %v", code, out)
	}
	if code, _ := doJSON(t, mux, "GET", "/api/ext/graph/hints", nil); code != 400 {
		t.Fatalf("list without filter should 400, got %d", code)
	}
	// Get.
	code, out = doJSON(t, mux, "GET", "/api/ext/graph/hints/1", nil)
	if code != 200 || out["hint"] == nil {
		t.Fatalf("get hint: %d %v", code, out)
	}
	if code, _ := doJSON(t, mux, "GET", "/api/ext/graph/hints/999", nil); code != 404 {
		t.Fatalf("missing hint should 404, got %d", code)
	}
	// Update.
	code, out = doJSON(t, mux, "PATCH", "/api/ext/graph/hints/1", map[string]any{"text": "focus authz", "asset_ids": []int{5}})
	if code != 200 || out["hint"].(map[string]any)["text"] != "focus authz" {
		t.Fatalf("update hint: %d %v", code, out)
	}
	if code, _ := doJSON(t, mux, "PATCH", "/api/ext/graph/hints/1", map[string]any{"text": ""}); code != 400 {
		t.Fatalf("empty update text should 400, got %d", code)
	}
	// Delete then default list hides it but include_deleted shows it.
	if code, _ := doJSON(t, mux, "DELETE", "/api/ext/graph/hints/1", nil); code != 200 {
		t.Fatalf("delete hint failed: %d", code)
	}
	if code, _ := doJSON(t, mux, "DELETE", "/api/ext/graph/hints/1", nil); code != 404 {
		t.Fatalf("double delete should 404, got %d", code)
	}
	code, out = doJSON(t, mux, "GET", "/api/ext/graph/hints?exploration_id=7", nil)
	if code != 200 || len(out["hints"].([]any)) != 0 {
		t.Fatalf("deleted hint should be hidden: %d %v", code, out)
	}
	code, out = doJSON(t, mux, "GET", "/api/ext/graph/hints?exploration_id=7&include_deleted=1", nil)
	if code != 200 || len(out["hints"].([]any)) != 1 {
		t.Fatalf("include_deleted should show hint: %d %v", code, out)
	}
	// Service direct validation: origin defaults, get fake id.
	svc := m.Hints()
	h, err := svc.Create(context.Background(), HintInput{ExplorationID: 9, Text: " direct "})
	if err != nil || h.Text != "direct" || h.Origin != "operator" {
		t.Fatalf("direct create: %+v err=%v", h, err)
	}
	if _, err := svc.List(context.Background(), HintFilter{}); err == nil {
		t.Fatal("list without filter should error")
	}
	_ = id
}

func TestIntentDropHTTPAndValidation(t *testing.T) {
	store := &fakeIntentDropStore{result: IntentDropResult{ExplorationID: 7, Summary: "old direction"}}
	m := NewModule(Options{IntentDrops: store})
	mux := moduleMux(m)

	// Missing reason -> 400, store not called.
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/intents/55/drop", map[string]any{"reason": " "}); code != 400 {
		t.Fatalf("missing reason should 400, got %d", code)
	}
	if len(store.calls) != 0 {
		t.Fatal("store should not be called on validation failure")
	}
	// Hard mode is rejected (soft preserves history).
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/intents/55/drop", map[string]any{"reason": "wrong", "mode": "hard"}); code != 400 {
		t.Fatalf("hard mode should 400, got %d", code)
	}
	// Success -> 200 with state deleted + reason + summary.
	code, out := doJSON(t, mux, "POST", "/api/ext/graph/intents/55/drop", map[string]any{"reason": "wrong direction", "actor": "planner"})
	if code != 200 {
		t.Fatalf("drop failed: %d %v", code, out)
	}
	res := out["intent"].(map[string]any)
	if res["state"] != "deleted" || res["delete_reason"] != "wrong direction" || res["summary"] != "old direction" {
		t.Fatalf("unexpected drop result: %v", res)
	}
	if len(store.calls) != 1 || store.calls[0].Reason != "wrong direction" || store.calls[0].Actor != "planner" {
		t.Fatalf("store call: %+v", store.calls)
	}
	// Not found -> 404; conflict -> 409.
	store.err = ErrNotFound
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/intents/55/drop", map[string]any{"reason": "x"}); code != 404 {
		t.Fatalf("not found should 404, got %d", code)
	}
	store.err = errors.Join(ErrConflict)
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/intents/55/drop", map[string]any{"reason": "x"}); code != 409 {
		t.Fatalf("conflict should 409, got %d", code)
	}
	// Bad id.
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/intents/abc/drop", map[string]any{"reason": "x"}); code != 400 {
		t.Fatalf("bad id should 400, got %d", code)
	}
}

func TestSeedHTTPWithFakeStores(t *testing.T) {
	store := &fakeSeedStore{ledger: map[string]int64{}}
	loader := fakeSurfaceLoader{surfaces: []seed.Surface{
		{Key: "asset:1", Kind: "asset", Label: "app.example.com", AssetID: 1, Target: "app.example.com"},
	}}
	m := NewModule(Options{SeedStore: store, SurfaceLoader: loader})
	mux := moduleMux(m)

	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/seed", map[string]any{"families": []string{"authz"}}); code != 400 {
		t.Fatalf("missing exploration/task should 400, got %d", code)
	}
	code, out := doJSON(t, mux, "POST", "/api/ext/graph/seed", map[string]any{
		"exploration_id": 7, "families": []string{"authz", "injection"},
	})
	if code != 200 {
		t.Fatalf("seed failed: %d %v", code, out)
	}
	res := out["result"].(map[string]any)
	if res["created_count"].(float64) != 2 {
		t.Fatalf("expected 2 created: %v", res)
	}
	// Second call idempotent.
	code, out = doJSON(t, mux, "POST", "/api/ext/graph/seed", map[string]any{
		"exploration_id": 7, "families": []string{"authz", "injection"},
	})
	if code != 200 {
		t.Fatalf("second seed failed: %d", code)
	}
	res = out["result"].(map[string]any)
	if res["created_count"].(float64) != 0 || res["skipped_count"].(float64) != 2 {
		t.Fatalf("second seed not idempotent: %v", res)
	}
	// Dry run creates nothing new and doesn't insert.
	code, out = doJSON(t, mux, "POST", "/api/ext/graph/seed", map[string]any{
		"exploration_id": 7, "families": []string{"ssrf"}, "dry_run": true,
	})
	if code != 200 || out["result"].(map[string]any)["dry_run"] != true {
		t.Fatalf("dry run failed: %d %v", code, out)
	}
}

func TestCoverageHTTPAndValidationsWithInjectGate(t *testing.T) {
	gate := verify.NewGate(nil, nil, func(string) string { return "" })
	gate.LoadFunc = func(_ context.Context, taskID, _ int64) (*verify.CoverageInput, error) {
		classes := []verify.WeaknessClass{{Key: "authz", Label: "Authz"}}
		surfaces := []verify.Surface{{Key: "asset:1", Kind: "asset", Label: "app", AssetID: 1}}
		return &verify.CoverageInput{
			TaskID: taskID, Classes: classes, Surfaces: surfaces,
			Hits: []verify.CoverageHit{
				{SurfaceKey: "asset:1", ClassKey: "authz", Account: "A", NodeID: 1},
				{SurfaceKey: "asset:1", ClassKey: "authz", Account: "B", NodeID: 2},
			},
		}, nil
	}
	m := NewModule(Options{Gate: gate})
	mux := moduleMux(m)

	// Feature flag is off by default.
	code, out := doJSON(t, mux, "GET", "/api/ext/graph/coverage?task_id=5", nil)
	if code != 200 {
		t.Fatalf("coverage failed: %d %v", code, out)
	}
	if out["enabled"] != false {
		t.Fatalf("gate should default disabled: %v", out)
	}
	res := out["result"].(map[string]any)
	if res["allowed"] != true || res["coverage_pct"].(float64) != 100 {
		t.Fatalf("coverage result: %v", res)
	}
	matrix := out["matrix"].(map[string]any)
	if len(matrix["cells"].([]any)) != 2 {
		t.Fatalf("matrix cells: %v", matrix)
	}
	if code, _ := doJSON(t, mux, "GET", "/api/ext/graph/coverage", nil); code != 400 {
		t.Fatalf("missing task_id should 400, got %d", code)
	}
	// Validation GET requires task_id; POST requires validator (DB nil -> 400 error).
	if code, _ := doJSON(t, mux, "GET", "/api/ext/graph/validations", nil); code != 400 {
		t.Fatalf("validation missing task_id should 400, got %d", code)
	}
	if code, _ := doJSON(t, mux, "POST", "/api/ext/graph/validations", map[string]any{"task_id": 5, "approved": true}); code != 400 {
		t.Fatalf("validation missing validator should 400, got %d", code)
	}
	// Module without gate returns 503.
	m2 := NewModule(Options{})
	mux2 := moduleMux(m2)
	if code, _ := doJSON(t, mux2, "GET", "/api/ext/graph/coverage?task_id=5", nil); code != 503 {
		t.Fatalf("nil gate should 503, got %d", code)
	}
	if code, _ := doJSON(t, mux2, "GET", "/api/ext/graph/hints?task_id=1", nil); code != 503 {
		t.Fatalf("nil hints should 503, got %d", code)
	}
	if code, _ := doJSON(t, mux2, "GET", "/api/ext/graph/budget?task_id=1", nil); code != 503 {
		t.Fatalf("nil db budget should 503, got %d", code)
	}
	// Missing db row fields: budget with db still 503 because nil; fine.
}

func TestAutoSeedTaskDisabledByDefault(t *testing.T) {
	settings := mapSettings{}
	res, applied, err := AutoSeedTask(context.Background(), nil, settings, func(string) string { return "" }, 1, 1)
	if err != nil || applied || res.CreatedCount != 0 {
		t.Fatalf("auto seed should be disabled no-op: res=%+v applied=%v err=%v", res, applied, err)
	}
}

type mapSettings map[string]string

func (m mapSettings) GetSetting(key string) (string, bool, error) {
	v, ok := m[key]
	return v, ok, nil
}

func TestModuleNameAndRoutes(t *testing.T) {
	m := NewModule(Options{})
	if m.Name() != "graph" {
		t.Fatalf("module name: %s", m.Name())
	}
	seen := map[string]bool{}
	for _, r := range m.Routes() {
		key := r.Method + " " + r.Pattern
		if seen[key] {
			t.Fatalf("duplicate route %s", key)
		}
		seen[key] = true
		if !strings.HasPrefix(r.Pattern, "/api/ext/graph/") || r.Handler == nil {
			t.Fatalf("bad route: %+v", r)
		}
	}
	for _, want := range []string{
		"GET /api/ext/graph/hints", "POST /api/ext/graph/hints", "PATCH /api/ext/graph/hints/{id}",
		"DELETE /api/ext/graph/hints/{id}", "GET /api/ext/graph/coverage", "POST /api/ext/graph/seed",
		"POST /api/ext/graph/intents/{id}/drop",
	} {
		if !seen[want] {
			t.Fatalf("missing route %s", want)
		}
	}
}
