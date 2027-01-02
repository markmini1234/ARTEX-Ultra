package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/ext/kernel"
)

type fakeAuditStore struct {
	taskExp  map[int64]int64
	meta     map[int64]GraphMeta
	nodes    map[int64][]Node
	edges    map[int64][]Edge
	replays  map[string]Replay
	sessions []ActiveSession
	intents  []IntentRef
	coverage map[int64]CoverageReport
}

func newFakeAuditStore() *fakeAuditStore {
	return &fakeAuditStore{
		taskExp:  map[int64]int64{},
		meta:     map[int64]GraphMeta{},
		nodes:    map[int64][]Node{},
		edges:    map[int64][]Edge{},
		replays:  map[string]Replay{},
		coverage: map[int64]CoverageReport{},
	}
}

func (f *fakeAuditStore) TaskExploration(_ context.Context, taskID int64) (int64, error) {
	id, ok := f.taskExp[taskID]
	if !ok {
		return 0, sql.ErrNoRows
	}
	return id, nil
}
func (f *fakeAuditStore) LoadGraph(_ context.Context, expID int64) (GraphMeta, []Node, []Edge, error) {
	m, ok := f.meta[expID]
	if !ok {
		return GraphMeta{}, nil, nil, sql.ErrNoRows
	}
	return m, f.nodes[expID], f.edges[expID], nil
}
func (f *fakeAuditStore) GetReplay(_ context.Context, sessionID string, runID int64) (Replay, error) {
	if sessionID != "" {
		if r, ok := f.replays[sessionID]; ok {
			return r, nil
		}
		return Replay{}, sql.ErrNoRows
	}
	for _, r := range f.replays {
		if r.Run.ID == runID {
			return r, nil
		}
	}
	return Replay{}, sql.ErrNoRows
}
func (f *fakeAuditStore) ListActiveSessions(_ context.Context, taskID string) ([]ActiveSession, error) {
	if taskID == "" {
		return f.sessions, nil
	}
	out := []ActiveSession{}
	for _, s := range f.sessions {
		if s.TaskID == taskID {
			out = append(out, s)
		}
	}
	return out, nil
}
func (f *fakeAuditStore) ListActiveIntents(_ context.Context, taskID string) ([]IntentRef, error) {
	return f.intents, nil
}
func (f *fakeAuditStore) CoverageReport(_ context.Context, taskID int64) (CoverageReport, error) {
	r, ok := f.coverage[taskID]
	if !ok {
		return CoverageReport{}, sql.ErrNoRows
	}
	return r, nil
}

func newTestMux(m *Module) *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range m.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
	return mux
}

func doGet(mux *http.ServeMux, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", path, nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func ts(min int) time.Time {
	return time.Date(2026, 12, 30, 10, min, 0, 0, time.UTC)
}

func fixtureGraph(f *fakeAuditStore, expID int64, offset int64) {
	p := func(s string) json.RawMessage { return json.RawMessage(s) }
	f.meta[expID] = GraphMeta{ID: expID, Goal: "assess example.com", Status: "open"}
	f.nodes[expID] = []Node{
		{ID: offset + 1, Kind: "goal", Payload: p(`{"title":"assess"}`), State: "open", CreatedAt: ts(1)},
		{ID: offset + 2, Kind: "fact", Payload: p(`{"title":"target example.com","summary":"scope root"}`), State: "confirmed", CreatedAt: ts(1)},
		{ID: offset + 3, Kind: "finding", Payload: p(`{"title":"Reflected XSS","summary":"search endpoint"}`), State: "confirmed", CreatedAt: ts(2)},
		{ID: offset + 4, Kind: "intent", Payload: p(`{"title":"test IDOR","summary":"object ids"}`), State: "running", Priority: 5, CreatedAt: ts(3)},
		{ID: offset + 5, Kind: "hint", Payload: p(`{"title":"check \"quoted\" param"}`), State: "active", CreatedAt: ts(4)},
	}
	f.edges[expID] = []Edge{
		{SrcID: offset + 2, DstID: offset + 4, Rel: "spawns"},
		{SrcID: offset + 4, DstID: offset + 3, Rel: "yields"},
	}
	f.taskExp[5] = expID
}

func TestExportJSONDOTAndTimeline(t *testing.T) {
	fs := newFakeAuditStore()
	fixtureGraph(fs, 10, 0)
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doGet(mux, "/api/ext/audit/export?task_id=5")
	if rr.Code != 200 {
		t.Fatalf("export json: %d %s", rr.Code, rr.Body.String())
	}
	var exp Export
	if err := json.Unmarshal(rr.Body.Bytes(), &exp); err != nil {
		t.Fatal(err)
	}
	if exp.Subject != "task:5" || exp.TaskID != 5 || exp.ExplorationID != 10 {
		t.Fatalf("subject: %+v", exp)
	}
	if len(exp.Nodes) != 5 || len(exp.Edges) != 2 {
		t.Fatalf("graph sizes: nodes=%d edges=%d", len(exp.Nodes), len(exp.Edges))
	}
	if exp.Stats.Intents != 1 || exp.Stats.Facts != 1 || exp.Stats.Findings != 1 || exp.Stats.ConfirmedFindings != 1 || exp.Stats.Hints != 1 {
		t.Fatalf("stats: %+v", exp.Stats)
	}
	// Timeline kinds ordered by created_at: fact(1), finding(2), intent(3), hint(4).
	gotKinds := []string{}
	for _, e := range exp.Timeline {
		gotKinds = append(gotKinds, e.Kind)
	}
	wantKinds := []string{"fact", "finding", "intent", "hint"}
	if strings.Join(gotKinds, ",") != strings.Join(wantKinds, ",") {
		t.Fatalf("timeline kinds = %v, want %v", gotKinds, wantKinds)
	}
	if exp.Timeline[0].Order != 1 || exp.Timeline[0].Title != "target example.com" {
		t.Fatalf("timeline first: %+v", exp.Timeline[0])
	}

	rr = doGet(mux, "/api/ext/audit/export?exploration_id=10&format=dot")
	if rr.Code != 200 || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/vnd.graphviz") {
		t.Fatalf("export dot: %d ct=%s", rr.Code, rr.Header().Get("Content-Type"))
	}
	dot := rr.Body.String()
	if !strings.Contains(dot, "digraph artex_exploration") || !strings.Contains(dot, "n2 -> n4 [label=\"spawns\"]") {
		t.Fatalf("dot missing graph/edge: %s", dot)
	}
	if !strings.Contains(dot, `check \"quoted\" param`) {
		t.Fatalf("dot did not escape quotes: %s", dot)
	}

	rr = doGet(mux, "/api/ext/audit/timeline?exploration_id=10")
	if rr.Code != 200 {
		t.Fatalf("timeline: %d %s", rr.Code, rr.Body.String())
	}
	var tl struct {
		ExplorationID int64           `json:"exploration_id"`
		Timeline      []TimelineEntry `json:"timeline"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &tl); err != nil {
		t.Fatal(err)
	}
	if tl.ExplorationID != 10 || len(tl.Timeline) != 4 || tl.Timeline[2].Kind != "intent" {
		t.Fatalf("timeline body: %+v", tl)
	}

	// Error paths.
	if rr = doGet(mux, "/api/ext/audit/export"); rr.Code != 400 {
		t.Fatalf("missing subject expected 400, got %d", rr.Code)
	}
	if rr = doGet(mux, "/api/ext/audit/export?task_id=999"); rr.Code != 404 {
		t.Fatalf("missing task expected 404, got %d", rr.Code)
	}
	if rr = doGet(mux, "/api/ext/audit/export?exploration_id=999"); rr.Code != 404 {
		t.Fatalf("missing exploration expected 404, got %d", rr.Code)
	}
	if rr = doGet(mux, "/api/ext/audit/export?exploration_id=10&format=xml"); rr.Code != 400 {
		t.Fatalf("bad format expected 400, got %d", rr.Code)
	}
}

func TestDiffEndpoint(t *testing.T) {
	fs := newFakeAuditStore()
	p := func(s string) json.RawMessage { return json.RawMessage(s) }
	fs.meta[10] = GraphMeta{ID: 10, Goal: "g1", Status: "open"}
	fs.nodes[10] = []Node{
		{ID: 1, Kind: "fact", Payload: p(`{"title":"target example.com"}`), State: "confirmed", CreatedAt: ts(1)},
		{ID: 2, Kind: "intent", Payload: p(`{"title":"test IDOR"}`), State: "running", Priority: 5, CreatedAt: ts(2)},
		{ID: 3, Kind: "finding", Payload: p(`{"title":"XSS"}`), State: "confirmed", CreatedAt: ts(3)},
	}
	fs.edges[10] = []Edge{
		{SrcID: 1, DstID: 2, Rel: "spawns"},
		{SrcID: 2, DstID: 3, Rel: "yields"},
	}
	fs.meta[20] = GraphMeta{ID: 20, Goal: "g2", Status: "achieved"}
	fs.nodes[20] = []Node{
		{ID: 21, Kind: "fact", Payload: p(`{"title":"target example.com"}`), State: "confirmed", CreatedAt: ts(1)},
		{ID: 22, Kind: "intent", Payload: p(`{"title":"test IDOR"}`), State: "done", Priority: 8, CreatedAt: ts(2)},
		{ID: 23, Kind: "finding", Payload: p(`{"title":"SQLi"}`), State: "confirmed", CreatedAt: ts(4)},
	}
	fs.edges[20] = []Edge{
		{SrcID: 21, DstID: 22, Rel: "spawns"},
		{SrcID: 22, DstID: 23, Rel: "yields"},
	}
	fs.taskExp[7] = 10
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doGet(mux, "/api/ext/audit/diff?a_exploration_id=10&b_exploration_id=20")
	if rr.Code != 200 {
		t.Fatalf("diff: %d %s", rr.Code, rr.Body.String())
	}
	var d DiffResult
	if err := json.Unmarshal(rr.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Summary.Added != 1 || d.Summary.Removed != 1 || d.Summary.Changed != 1 || d.Summary.Unchanged != 1 {
		t.Fatalf("summary: %+v", d.Summary)
	}
	if d.Summary.EdgesAdded != 1 || d.Summary.EdgesRemoved != 1 || d.Summary.EdgesUnchanged != 1 {
		t.Fatalf("edge summary: %+v", d.Summary)
	}
	if d.Added[0].Title != "SQLi" || d.Removed[0].Title != "XSS" {
		t.Fatalf("added/removed: %+v %+v", d.Added, d.Removed)
	}
	changed := d.Changed[0]
	if changed.AState != "running" || changed.BState != "done" || changed.APriority != 5 || changed.BPriority != 8 {
		t.Fatalf("changed: %+v", changed)
	}
	fields := strings.Join(changed.ChangedFields, ",")
	if !strings.Contains(fields, "state") || !strings.Contains(fields, "priority") {
		t.Fatalf("changed fields: %v", changed.ChangedFields)
	}

	// Task-side alias.
	rr = doGet(mux, "/api/ext/audit/diff?a_task_id=7&b_exploration_id=20")
	if rr.Code != 200 {
		t.Fatalf("diff task alias: %d %s", rr.Code, rr.Body.String())
	}
	rr = doGet(mux, "/api/ext/audit/diff?a_task_id=7")
	if rr.Code != 400 {
		t.Fatalf("missing side B expected 400, got %d", rr.Code)
	}
	rr = doGet(mux, "/api/ext/audit/diff?a_exploration_id=999&b_exploration_id=20")
	if rr.Code != 404 {
		t.Fatalf("missing side expected 404, got %d", rr.Code)
	}
}

func TestReplayAndCooperativeSessions(t *testing.T) {
	fs := newFakeAuditStore()
	result := json.RawMessage(`{"summary":"done","facts":[{"title":"f1"}],"intents":[{"title":"i1"}],"findings":[{"title":"x1"}],"transcript":[{"role":"assistant","content":"hi"}]}`)
	run := RunRecord{
		ID: 11, SessionID: "sess-1", Profile: "claude", Adapter: "claudecode",
		TaskID: "5", IntentID: "2", Status: "finished", ExitCode: 0, ElapsedMS: 1234,
		Spec: json.RawMessage(`{"brief":"b"}`), Result: result, CreatedAt: ts(1),
	}
	msgs := []RunMessage{
		{ID: 1, SessionID: "sess-1", Seq: 1, Role: "assistant", Content: "working", CreatedAt: ts(1)},
		{ID: 2, SessionID: "sess-1", Seq: 2, Role: "user", Content: "continue", CreatedAt: ts(2)},
	}
	fs.replays["sess-1"] = BuildReplay(run, msgs)
	fs.sessions = []ActiveSession{
		{RunID: 21, SessionID: "sess-1", TaskID: "5", IntentID: "2", Status: "running", CreatedAt: ts(1)},
		{RunID: 22, SessionID: "sess-2", TaskID: "5", IntentID: "9", Status: "pending", CreatedAt: ts(2)},
		{RunID: 23, SessionID: "sess-3", TaskID: "6", IntentID: "99", Status: "running", CreatedAt: ts(3)},
	}
	fs.intents = []IntentRef{
		{ID: 2, ExplorationID: 10, TaskID: 5, Title: "test IDOR", State: "running", CreatedAt: ts(1), Sessions: []string{}},
		{ID: 9, ExplorationID: 10, TaskID: 5, Title: "test SSRF", State: "open", CreatedAt: ts(2), Sessions: []string{}},
	}
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doGet(mux, "/api/ext/audit/replay?session_id=sess-1")
	if rr.Code != 200 {
		t.Fatalf("replay: %d %s", rr.Code, rr.Body.String())
	}
	var rep Replay
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Run.SessionID != "sess-1" || rep.Summary != "done" || len(rep.Messages) != 2 {
		t.Fatalf("replay body: %+v", rep)
	}
	if len(rep.Facts) != 1 || len(rep.Intents) != 1 || len(rep.Findings) != 1 || len(rep.Transcript) != 1 {
		t.Fatalf("structured arrays: facts=%d intents=%d findings=%d transcript=%d",
			len(rep.Facts), len(rep.Intents), len(rep.Findings), len(rep.Transcript))
	}
	if rr = doGet(mux, "/api/ext/audit/replay?session_id=nope"); rr.Code != 404 {
		t.Fatalf("missing replay expected 404, got %d", rr.Code)
	}
	if rr = doGet(mux, "/api/ext/audit/replay"); rr.Code != 400 {
		t.Fatalf("missing key expected 400, got %d", rr.Code)
	}
	// run_id lookup through fake.
	if rr = doGet(mux, "/api/ext/audit/replay?run_id=11"); rr.Code != 200 {
		t.Fatalf("replay by run_id: %d %s", rr.Code, rr.Body.String())
	}

	rr = doGet(mux, "/api/ext/audit/sessions?task_id=5")
	if rr.Code != 200 {
		t.Fatalf("sessions: %d %s", rr.Code, rr.Body.String())
	}
	var view CooperativeView
	if err := json.Unmarshal(rr.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.ActiveSessions) != 2 {
		t.Fatalf("expected 2 sessions for task 5, got %+v", view.ActiveSessions)
	}
	if len(view.Intents) != 2 {
		t.Fatalf("intents: %+v", view.Intents)
	}
	if len(view.Intents[0].Sessions) != 1 || view.Intents[0].Sessions[0] != "sess-1" {
		t.Fatalf("intent session attachment: %+v", view.Intents[0])
	}
	if len(view.Intents[1].Sessions) != 1 || view.Intents[1].Sessions[0] != "sess-2" {
		t.Fatalf("intent session attachment 2: %+v", view.Intents[1])
	}
	if view.GeneratedAt.IsZero() {
		t.Fatal("generated_at missing")
	}

	rr = doGet(mux, "/api/ext/audit/sessions")
	if rr.Code != 200 {
		t.Fatalf("sessions no filter: %d", rr.Code)
	}
}

func TestCoverageEndpointAndDimensions(t *testing.T) {
	pct := 0.5
	fs := newFakeAuditStore()
	fs.coverage[5] = CoverageReport{
		TaskID: 5, ExplorationID: 10, Enabled: true, ScopeRows: 2,
		Denominator: 4, Tested: 2, Pct: &pct,
		ByType: []CoverageByType{{Type: "service", Total: 2, Tested: 1}, {Type: "endpoint", Total: 2, Tested: 1}},
		Classes: &ClassCoverage{
			Dimensions:  []ClassDimensionCoverage{{Key: "authz", Label: "Access Control & IDOR", Total: 2, Tested: 1}},
			Assets:      []AssetClassCoverage{{AssetID: 1, Label: "https://x", Type: "service", Tested: []string{"authz"}, Missing: []string{"xss"}}},
			AssetsTotal: 2, AssetsWithGaps: 1,
		},
		Findings: FindingsSummary{Total: 2, ByStatus: map[string]int{"confirmed": 1, "pending": 1}, BySeverity: map[string]int{"high": 2}},
		Untested: []CoverageAsset{{ID: 3, Type: "endpoint", Label: "https://x/login"}},
	}
	m := &Module{store: fs}
	mux := newTestMux(m)

	rr := doGet(mux, "/api/ext/audit/coverage?task_id=5")
	if rr.Code != 200 {
		t.Fatalf("coverage: %d %s", rr.Code, rr.Body.String())
	}
	var rep CoverageReport
	if err := json.Unmarshal(rr.Body.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Denominator != 4 || rep.Tested != 2 || len(rep.ByType) != 2 || rep.Classes == nil || rep.Findings.Total != 2 {
		t.Fatalf("coverage report: %+v", rep)
	}
	if rr = doGet(mux, "/api/ext/audit/coverage"); rr.Code != 400 {
		t.Fatalf("missing task expected 400, got %d", rr.Code)
	}
	if rr = doGet(mux, "/api/ext/audit/coverage?task_id=999"); rr.Code != 404 {
		t.Fatalf("missing coverage expected 404, got %d", rr.Code)
	}

	// Pure dimension helpers: word-boundary match + asset-type applicability.
	if !mentionsDimension("found rce in upload", "rce") || mentionsDimension("read the source code", "rce") {
		t.Fatal("mentionsDimension word boundary broken")
	}
	dims := dimensionsForAsset("endpoint", "", "")
	foundAuthz := false
	for _, d := range dims {
		if d.key == "authz" {
			foundAuthz = true
		}
	}
	if !foundAuthz {
		t.Fatalf("endpoint dims missing authz: %+v", dims)
	}
	tested := testedDimensions("IDOR on /api/users and SQL injection", dims)
	joined := strings.Join(tested, ",")
	if !strings.Contains(joined, "authz") || !strings.Contains(joined, "injection") {
		t.Fatalf("tested dims = %v", tested)
	}
}

func TestModuleLifecycleAndReplayDefaults(t *testing.T) {
	m := NewModule(Options{})
	if m.Name() != "audit" || len(m.Routes()) == 0 {
		t.Fatalf("module metadata: name=%s routes=%d", m.Name(), len(m.Routes()))
	}
	if err := m.Init(context.Background(), kernel.Deps{}); err == nil {
		t.Fatal("Init without DB should fail")
	}
	rep := BuildReplay(RunRecord{SessionID: "s"}, nil)
	if rep.Facts == nil || rep.Intents == nil || rep.Findings == nil || rep.Transcript == nil || rep.Messages == nil {
		t.Fatalf("replay slices must be non-nil: %+v", rep)
	}
	if len(rep.Facts) != 0 || rep.Summary != "" {
		t.Fatalf("empty result should yield empty replay: %+v", rep)
	}
}
