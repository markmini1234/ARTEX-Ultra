package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	extkernel "github.com/Autumn-27/artex/ext/kernel"
)

type extHookTestModule struct{}

func (extHookTestModule) Name() string                               { return "testmod" }
func (extHookTestModule) Init(context.Context, extkernel.Deps) error { return nil }
func (extHookTestModule) Routes() []extkernel.Route {
	return []extkernel.Route{{
		Method:  "GET",
		Pattern: "/api/ext/testmod/ping",
		Handler: func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"pong": true})
		},
	}}
}
func (extHookTestModule) Close() error { return nil }

func TestExtHealthWhenKernelMissing(t *testing.T) {
	extkernel.SetCurrent(nil)
	defer extkernel.SetCurrent(nil)
	s := &Server{}
	rec := httptest.NewRecorder()
	s.extHealth(rec, httptest.NewRequest("GET", "/api/ext/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("health response: %d %s", rec.Code, rec.Body.String())
	}
}

func TestExtRoutesRegisteredOnlyWhenEnabled(t *testing.T) {
	extkernel.SetCurrent(nil)
	defer extkernel.SetCurrent(nil)

	// Disabled kernel: health works, module routes are not mounted.
	disabled := extkernel.New(extkernel.Config{Enabled: false, Modules: map[string]bool{"testmod": true}}, extkernel.Deps{})
	extkernel.SetCurrent(disabled)
	mux := http.NewServeMux()
	(&Server{}).registerExtRoutes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ext/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) {
		t.Fatalf("disabled health: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ext/testmod/ping", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled module route should 404, got %d", rec.Code)
	}

	// Enabled kernel: module route mounted.
	enabled := extkernel.New(extkernel.Config{Enabled: true, Modules: map[string]bool{"testmod": true}}, extkernel.Deps{})
	if err := enabled.Register(extHookTestModule{}); err != nil {
		t.Fatal(err)
	}
	if err := enabled.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	extkernel.SetCurrent(enabled)
	mux = http.NewServeMux()
	(&Server{}).registerExtRoutes(mux)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ext/testmod/ping", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pong":true`) {
		t.Fatalf("enabled module route: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/api/ext/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("enabled health: %d %s", rec.Code, rec.Body.String())
	}
}
