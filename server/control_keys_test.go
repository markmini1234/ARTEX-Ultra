package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/release"
	"github.com/Autumn-27/artex/security/secretbox"
)

func TestMigrateControlKeyMovesLegacyKeyOutsideWorkspace(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	keyDir := filepath.Join(t.TempDir(), "keys")
	legacy := filepath.Join(dataDir, "secrets", "secret.key")
	destination := filepath.Join(keyDir, "secrets", "secret.key")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		t.Fatal(err)
	}
	want := []byte("synthetic-control-key")
	if err := os.WriteFile(legacy, want, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := migrateControlKey(legacy, destination); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != string(want) {
		t.Fatalf("rollback copy = %q, err = %v", got, err)
	}
	got, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("migrated key = %q, want %q", got, want)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("destination mode = %v, want 0600", info.Mode().Perm())
	}
}

func TestMigrateControlKeyKeepsExistingDestination(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "data", "release-signing.key")
	destination := filepath.Join(root, "keys", "release-signing.key")
	for path, contents := range map[string]string{legacy: "current", destination: "current"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateControlKey(legacy, destination); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "current" {
		t.Fatalf("destination = %q, err = %v", got, err)
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != "current" {
		t.Fatalf("rollback copy = %q, err = %v", got, err)
	}
}

func TestMigrateControlKeyRefusesConflictingDestination(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "data", "release-signing.key")
	destination := filepath.Join(root, "keys", "release-signing.key")
	for path, contents := range map[string]string{legacy: "legacy", destination: "current"} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := migrateControlKey(legacy, destination); err == nil {
		t.Fatal("conflicting keys were accepted")
	}
	for path, want := range map[string]string{legacy: "legacy", destination: "current"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("key %s = %q, err = %v", path, got, err)
		}
	}
}

func TestValidateControlKeyDirRejectsWorkspaceDescendant(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	for _, keyDir := range []string{dataDir, filepath.Join(dataDir, "keys")} {
		if err := validateControlKeyDir(keyDir, dataDir); err == nil {
			t.Fatalf("validateControlKeyDir(%q, %q) succeeded", keyDir, dataDir)
		}
	}
	if err := validateControlKeyDir(filepath.Join(filepath.Dir(dataDir), "keys"), dataDir); err != nil {
		t.Fatalf("sibling key directory rejected: %v", err)
	}
}

func TestValidateControlKeyDirResolvesSymlinkedWorkspace(t *testing.T) {
	root := t.TempDir()
	realData := filepath.Join(root, "real-data")
	if err := os.MkdirAll(realData, 0o755); err != nil {
		t.Fatal(err)
	}
	linkedData := filepath.Join(root, "linked-data")
	if err := os.Symlink(realData, linkedData); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if err := validateControlKeyDir(filepath.Join(realData, "keys"), linkedData); err == nil {
		t.Fatal("symlinked workspace accepted an in-workspace key directory")
	}
	caseAlias := filepath.Join(root, "REAL-DATA", "keys")
	if err := os.MkdirAll(filepath.Join(realData, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(caseAlias); err == nil {
		if err := validateControlKeyDir(caseAlias, realData); err == nil {
			t.Fatal("case-aliased in-workspace key directory was accepted")
		}
	}
}

func TestControlKeyDirIsStableAndOutsideWorkspace(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	got := controlKeyDir(dataDir)
	want := filepath.Join(filepath.Dir(dataDir), controlKeyDirName)
	if got != want {
		t.Fatalf("controlKeyDir(%q) = %q, want %q", dataDir, got, want)
	}
	if err := validateControlKeyDir(got, dataDir); err != nil {
		t.Fatalf("control key directory rejected: %v", err)
	}
}

func TestMirrorControlKeyKeepsRotationRestartCompatible(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, "data", "release-signing.key")
	destination := filepath.Join(root, "keys", "release-signing.key")
	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("rotated"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := mirrorControlKey(destination, legacy); err != nil {
		t.Fatal(err)
	}
	if err := migrateControlKey(legacy, destination); err != nil {
		t.Fatalf("restart migration rejected mirrored rotation: %v", err)
	}
	got, err := os.ReadFile(legacy)
	if err != nil || string(got) != "rotated" {
		t.Fatalf("legacy rotation copy = %q, err = %v", got, err)
	}
}

func TestMigrateControlKeysMovesEveryLegacyKey(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := filepath.Join(root, controlKeyDirName)
	legacy := map[string]string{
		filepath.Join("secrets", "secret.key"): "secretbox",
		"release-signing.key":                  "current",
		"release-signing.next.key":             "next",
	}
	for rel, contents := range legacy {
		path := filepath.Join(dataDir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if err := migrateControlKeys(dataDir, keyDir); err != nil {
		t.Fatal(err)
	}
	for rel, want := range legacy {
		legacyBytes, err := os.ReadFile(filepath.Join(dataDir, rel))
		if err != nil || string(legacyBytes) != want {
			t.Fatalf("rollback copy %s = %q, err = %v", rel, legacyBytes, err)
		}
		got, err := os.ReadFile(filepath.Join(keyDir, rel))
		if err != nil || string(got) != want {
			t.Fatalf("migrated %s = %q, err = %v", rel, got, err)
		}
	}
}

func TestControlPlaneKeysStayOutsideViewerWorkspace(t *testing.T) {
	rig := newRBACRig(t)
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := controlKeyDir(dataDir)
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := release.LoadOrCreateKey(filepath.Join(keyDir, "release-signing.key")); err != nil {
		t.Fatal(err)
	}
	box, err := secretbox.LoadOrCreateKey(filepath.Join(keyDir, "secrets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Seal("SYNTHETIC-CREDENTIAL"); err != nil {
		t.Fatal(err)
	}
	rig.s.m.dir = dataDir

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/workspace/list", rig.s.wsList)
	mux.HandleFunc("GET /api/workspace/read", rig.s.wsRead)
	mux.HandleFunc("GET /api/workspace/download", rig.s.wsDownload)
	h := rig.s.requireAuth(rig.s.requirePermission(mux))
	name := fmt.Sprintf("viewer-key-regression-%d", time.Now().UnixNano())
	rig.mkUser(t, name, "viewer-pass-123", "viewer")
	token := rig.login(t, name, "viewer-pass-123")
	do := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	listed := do("/api/workspace/list?path=")
	if listed.Code != http.StatusOK {
		t.Fatalf("viewer list = %d %s", listed.Code, listed.Body)
	}
	var body struct {
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(listed.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, entry := range body.Entries {
		if strings.Contains(entry.Name, "release-signing") || entry.Name == "secrets" || entry.Name == controlKeyDirName {
			t.Fatalf("control-plane key path listed in workspace: %+v", entry)
		}
	}
	for _, target := range []string{
		"/api/workspace/read?path=release-signing.key",
		"/api/workspace/download?path=secrets/secret.key",
	} {
		if rec := do(target); rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
			t.Fatalf("viewer request %s = %d %s, want 400/404", target, rec.Code, rec.Body)
		}
	}
}

func TestWorkspaceRejectsSymlinkAliasToControlKeys(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := filepath.Join(root, controlKeyDirName)
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keyDir, "release-signing.key"), []byte("synthetic-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyDir, filepath.Join(dataDir, "alias")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	s := &Server{m: &Manager{dir: dataDir}}
	for _, target := range []string{"alias", "alias/release-signing.key"} {
		if got, ok := s.wsResolve(target); ok {
			t.Fatalf("wsResolve(%q) = %q, want rejection", target, got)
		}
	}
}

func TestWorkspaceRejectsDanglingSymlinkWrite(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	outside := filepath.Join(root, "outside", "created.txt")
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDir, "dangling")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	s := &Server{m: &Manager{dir: dataDir}}
	if got, ok := s.wsResolve("dangling"); ok {
		t.Fatalf("wsResolve(dangling) = %q, want rejection", got)
	}
}

func TestWorkspaceHidesRollbackKeyCopies(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	for path, contents := range map[string]string{
		filepath.Join(dataDir, "jwt.key"):                  strings.Repeat("j", 32),
		filepath.Join(dataDir, "release-signing.key"):      "release",
		filepath.Join(dataDir, "release-signing.next.key"): "next",
		filepath.Join(dataDir, "secrets", "secret.key"):    "secretbox",
	} {
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: &Manager{dir: dataDir}}
	for _, target := range []string{
		"jwt.key", "JWT.KEY", "jwt.key.", "jwt.key:stream",
		"release-signing.key", "Release-Signing.Key", "release-signing.key.", "release-signing.key:stream",
		"release-signing.next.key", "Release-Signing.Next.Key", "release-signing.next.key.",
		"secrets/secret.key", "Secrets/Secret.Key", "secrets./secret.key",
	} {
		if got, ok := s.wsResolve(target); ok {
			t.Fatalf("wsResolve(%q) = %q, want denied rollback key", target, got)
		}
	}
	rec := httptest.NewRecorder()
	s.wsList(rec, httptest.NewRequest(http.MethodGet, "/api/workspace/list?path=", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("workspace list = %d %s", rec.Code, rec.Body)
	}
	for _, denied := range []string{"jwt.key", "release-signing.key", "release-signing.next.key", "secrets"} {
		if strings.Contains(rec.Body.String(), denied) {
			t.Fatalf("workspace list exposed denied path %q: %s", denied, rec.Body)
		}
	}
}

func TestLoadOrCreateJWTKeyMigratesBaseDirKey(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := filepath.Join(root, controlKeyDirName)
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("j", 32)
	legacy := filepath.Join(root, jwtKeyFilename)
	if err := os.WriteFile(legacy, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("jwt key = %q, want legacy key", got)
	}
	if got, err := os.ReadFile(legacy); err != nil || string(got) != want {
		t.Fatalf("legacy jwt rollback copy = %q, err = %v", got, err)
	}
	stored, err := os.ReadFile(filepath.Join(keyDir, jwtKeyFilename))
	if err != nil || string(stored) != want {
		t.Fatalf("stored jwt key = %q, err = %v", stored, err)
	}
}

func TestLoadOrCreateJWTKeyMigratesExplicitLegacyDir(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	dataDir := filepath.Join(root, "custom-data")
	keyDir := filepath.Join(root, "private-keys")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := strings.Repeat("k", 32)
	legacy := filepath.Join(baseDir, jwtKeyFilename)
	if err := os.WriteFile(legacy, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadOrCreateJWTKey(keyDir, dataDir, baseDir)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("jwt key = %q, want explicit legacy key", got)
	}
	stored, err := os.ReadFile(filepath.Join(keyDir, jwtKeyFilename))
	if err != nil || string(stored) != want {
		t.Fatalf("stored jwt key = %q, err = %v", stored, err)
	}
}

func TestLoadOrCreateJWTKeyRefusesConflict(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	keyDir := filepath.Join(root, controlKeyDirName)
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(root, jwtKeyFilename)
	destination := filepath.Join(keyDir, jwtKeyFilename)
	if err := os.WriteFile(legacy, []byte(strings.Repeat("a", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte(strings.Repeat("b", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateJWTKey(keyDir, dataDir); err == nil {
		t.Fatal("conflicting jwt keys were accepted")
	}
	for _, path := range []string{legacy, destination} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("key %s was removed: %v", path, err)
		}
	}
}
