package server

import (
	"net/http"

	extkernel "github.com/Autumn-27/artex/ext/kernel"
)

// ARTEX-EXT(kernel): extension routes. Health is always available (behind the
// standard /api/* JWT + permission middleware); module routes are only
// registered when the kernel feature flag is enabled at boot.
func (s *Server) registerExtRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ext/health", s.extHealth)
	k := extkernel.Current()
	if k == nil || !k.Enabled() {
		return
	}
	for _, r := range k.Routes() {
		mux.HandleFunc(r.Method+" "+r.Pattern, r.Handler)
	}
}

func (s *Server) extHealth(w http.ResponseWriter, r *http.Request) {
	k := extkernel.Current()
	if k == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"enabled":     false,
			"modules":     []string{},
			"initialized": []string{},
			"version":     BuildVersion,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"enabled":     k.Enabled(),
		"modules":     k.ModuleNames(),
		"initialized": k.InitializedModules(),
		"version":     BuildVersion,
	})
}
