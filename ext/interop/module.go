// Package interop is the M9 kernel module wiring OpenHack triage/import and
// pente context/export adapters into the ARTEX extension kernel. It is
// registered default-off via ext.kernel.enabled + ext.interop.enabled.
package interop

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/ext/interop/openhack"
	"github.com/Autumn-27/artex/ext/interop/pente"
	"github.com/Autumn-27/artex/ext/kernel"
)

// Options configures the interop module.
type Options struct {
	PenteDB      string
	OpenHackDirs []string
	Getenv       func(string) string
}

// Module adapts interop adapters to the ext kernel.
type Module struct {
	opts Options

	mu      sync.RWMutex
	deps    kernel.Deps
	db      *sql.DB
	penteDB string
	ohDirs  []string
}

// NewModule creates the interop module.
func NewModule(opts Options) *Module { return &Module{opts: opts} }

func (m *Module) Name() string { return "interop" }

// Init applies ext/interop/schema.sql and captures dependencies.
func (m *Module) Init(ctx context.Context, deps kernel.Deps) error {
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	m.deps = deps
	m.db = deps.DB
	m.mu.Unlock()
	if deps.DB != nil {
		if err := EnsureSchema(ctx, deps.DB); err != nil {
			return fmt.Errorf("interop: apply schema: %w", err)
		}
	}
	penteDB := strings.TrimSpace(m.opts.PenteDB)
	if penteDB == "" && deps.Settings != nil {
		if v, ok, err := deps.Settings.GetSetting("ext.interop.pente.db"); err == nil && ok {
			penteDB = strings.TrimSpace(v)
		}
	}
	if penteDB == "" {
		penteDB = strings.TrimSpace(m.getenv("ARTEX_INTEROP_PENTE_DB"))
	}
	if penteDB == "" {
		penteDB = strings.TrimSpace(m.getenv("ARTEX_PENTE_DB"))
	}
	dirs := append([]string(nil), m.opts.OpenHackDirs...)
	if len(dirs) == 0 && deps.Settings != nil {
		if v, ok, err := deps.Settings.GetSetting("ext.interop.openhack.dirs"); err == nil && ok {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					dirs = append(dirs, p)
				}
			}
		}
	}
	if len(dirs) == 0 {
		if v := strings.TrimSpace(m.getenv("ARTEX_INTEROP_OPENHACK_DIRS")); v != "" {
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					dirs = append(dirs, p)
				}
			}
		}
	}
	m.mu.Lock()
	m.penteDB = penteDB
	m.ohDirs = dirs
	m.mu.Unlock()
	if deps.Events != nil {
		deps.Events.Publish(context.Background(), kernel.Event{
			Type: "interop.module.initialized",
			Payload: map[string]any{
				"pente_db_configured": penteDB != "",
				"openhack_dirs":       len(dirs),
			},
		})
	}
	return nil
}

func (m *Module) getenv(key string) string {
	if m.opts.Getenv != nil {
		return m.opts.Getenv(key)
	}
	if m.deps.Getenv != nil {
		return m.deps.Getenv(key)
	}
	return os.Getenv(key)
}

// Close releases module state (no long-lived resources yet).
func (m *Module) Close() error { return nil }

// Routes returns the interop HTTP routes.
func (m *Module) Routes() []kernel.Route {
	return []kernel.Route{
		{Method: "GET", Pattern: "/api/ext/interop/openhack/triage", Handler: m.handleOpenHackTriage},
		{Method: "POST", Pattern: "/api/ext/interop/openhack/triage", Handler: m.handleOpenHackTriage},
		{Method: "GET", Pattern: "/api/ext/interop/openhack/scan", Handler: m.handleOpenHackScan},
		{Method: "POST", Pattern: "/api/ext/interop/openhack/scan", Handler: m.handleOpenHackScan},
		{Method: "POST", Pattern: "/api/ext/interop/openhack/import", Handler: m.handleOpenHackImport},
		{Method: "GET", Pattern: "/api/ext/interop/pente/context", Handler: m.handlePenteContext},
		{Method: "POST", Pattern: "/api/ext/interop/pente/context", Handler: m.handlePenteContext},
		{Method: "POST", Pattern: "/api/ext/interop/pente/export", Handler: m.handlePenteExport},
		{Method: "GET", Pattern: "/api/ext/interop/pente/status", Handler: m.handlePenteStatus},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	return json.Unmarshal(body, v)
}

type pathsRequest struct {
	Paths  []string `json:"paths"`
	Dir    string   `json:"dir"`
	Path   string   `json:"path"`
	Format string   `json:"format"`
}

func (m *Module) defaultDirs() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.ohDirs...)
}

func resolvePaths(r *http.Request, req pathsRequest, defaults []string) []string {
	var paths []string
	if req.Dir != "" {
		paths = append(paths, req.Dir)
	}
	if req.Path != "" {
		paths = append(paths, req.Path)
	}
	paths = append(paths, req.Paths...)
	if len(paths) == 0 {
		if q := strings.TrimSpace(r.URL.Query().Get("dir")); q != "" {
			paths = append(paths, q)
		}
	}
	if len(paths) == 0 {
		if q := strings.TrimSpace(r.URL.Query().Get("path")); q != "" {
			paths = append(paths, q)
		}
	}
	if len(paths) == 0 {
		paths = append(paths, defaults...)
	}
	return paths
}

func (m *Module) handleOpenHackTriage(w http.ResponseWriter, r *http.Request) {
	var req pathsRequest
	if r.Method == http.MethodPost {
		if err := decodeBody(w, r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	paths := resolvePaths(r, req, m.defaultDirs())
	if len(paths) == 0 {
		writeErr(w, http.StatusBadRequest, "dir/path/paths is required (or configure ext.interop.openhack.dirs)")
		return
	}
	report, _, err := openhack.TriagePaths(paths...)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.Format, r.URL.Query().Get("format"))))
	if format == "markdown" || format == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(report.RenderMarkdown()))
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (m *Module) handleOpenHackScan(w http.ResponseWriter, r *http.Request) {
	var req pathsRequest
	if r.Method == http.MethodPost {
		if err := decodeBody(w, r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	paths := resolvePaths(r, req, m.defaultDirs())
	if len(paths) == 0 {
		writeErr(w, http.StatusBadRequest, "dir/path/paths is required (or configure ext.interop.openhack.dirs)")
		return
	}
	ds, err := openhack.LoadPaths(paths...)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	summary := openhack.SummarizeDataset(ds)
	format := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.Format, r.URL.Query().Get("format"))))
	if format == "markdown" || format == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(summary.RenderMarkdown()))
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

type importRequest struct {
	pathsRequest
	CompanyPrefix string `json:"company_prefix"`
	DryRun        bool   `json:"dry_run"`
}

func (m *Module) handleOpenHackImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req importRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	paths := resolvePaths(r, req.pathsRequest, m.defaultDirs())
	if len(paths) == 0 {
		writeErr(w, http.StatusBadRequest, "dir/path/paths is required (or configure ext.interop.openhack.dirs)")
		return
	}
	m.mu.RLock()
	db := m.db
	m.mu.RUnlock()
	if !req.DryRun && db == nil {
		writeErr(w, http.StatusServiceUnavailable, "interop database is not initialized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	res, err := openhack.ImportPaths(ctx, db, paths, openhack.ImportOptions{
		CompanyPrefix: req.CompanyPrefix,
		DryRun:        req.DryRun,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type penteContextRequest struct {
	DB     string `json:"db"`
	Target string `json:"target"`
	Limit  int    `json:"limit"`
}

func (m *Module) handlePenteContext(w http.ResponseWriter, r *http.Request) {
	var req penteContextRequest
	if r.Method == http.MethodPost {
		if err := decodeBody(w, r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	q := r.URL.Query()
	dbPath := firstNonEmpty(req.DB, q.Get("db"), m.configuredPenteDB())
	target := firstNonEmpty(req.Target, q.Get("target"))
	if dbPath == "" {
		writeErr(w, http.StatusBadRequest, "pente db path is required (configure ext.interop.pente.db or pass db)")
		return
	}
	if target == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	limit := req.Limit
	if limit == 0 {
		if v := q.Get("limit"); v != "" {
			_, _ = fmt.Sscanf(v, "%d", &limit)
		}
	}
	reader, err := pente.OpenReadOnly(dbPath)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	pctx, err := reader.Context(ctx, target, pente.ContextOptions{Limit: limit})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.EqualFold(q.Get("format"), "markdown") || strings.EqualFold(q.Get("format"), "md") {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(pctx.RenderMarkdown()))
		return
	}
	writeJSON(w, http.StatusOK, pctx)
}

func (m *Module) configuredPenteDB() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.penteDB
}

type penteExportRequest struct {
	Target  string `json:"target"`
	PenteDB string `json:"pente_db"`
	Format  string `json:"format"`
	Write   *bool  `json:"write"`
}

func (m *Module) handlePenteExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req penteExportRequest
	if err := decodeBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	target := firstNonEmpty(req.Target, r.URL.Query().Get("target"))
	m.mu.RLock()
	db := m.db
	m.mu.RUnlock()
	if db == nil {
		writeErr(w, http.StatusServiceUnavailable, "interop database is not initialized")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	bundle, err := pente.ReadARTEX(ctx, db, target)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	format := strings.ToLower(strings.TrimSpace(firstNonEmpty(req.Format, r.URL.Query().Get("format"))))
	if format == "ndjson" || format == "jsonl" {
		raw, err := pente.NDJSONBytes(bundle)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	// Optional SQLite write when a writable pente db path is explicitly supplied.
	writeSQLite := req.PenteDB != "" && (req.Write == nil || *req.Write)
	if writeSQLite {
		nFindings, nDead, err := pente.WriteSQLite(ctx, req.PenteDB, bundle)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := pente.RecordPenteLinks(ctx, db, req.PenteDB, target, bundle); err != nil {
			// best effort; do not fail the export response
			_ = err
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"schema":            "artex.interop.pente.export.result.v1",
			"target":            target,
			"pente_db":          req.PenteDB,
			"findings_written":  nFindings,
			"dead_ends_written": nDead,
			"export":            bundle,
		})
		return
	}
	writeJSON(w, http.StatusOK, bundle)
}

func (m *Module) handlePenteStatus(w http.ResponseWriter, r *http.Request) {
	dbPath := firstNonEmpty(r.URL.Query().Get("db"), m.configuredPenteDB())
	m.mu.RLock()
	deps := m.deps
	m.mu.RUnlock()
	st := pente.Status(r.Context(), dbPath)
	flags := map[string]string{}
	if deps.Settings != nil {
		for _, key := range []string{"ext.interop.enabled", "ext.interop.openhack.enabled", "ext.interop.pente.enabled"} {
			if v, ok, err := deps.Settings.GetSetting(key); err == nil && ok {
				flags[key] = v
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"schema":             "artex.interop.status.v1",
		"pente":              st,
		"pente_db":           dbPath,
		"openhack_dirs":      m.defaultDirs(),
		"flags":              flags,
		"module_initialized": true,
	})
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
