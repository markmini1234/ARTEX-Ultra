package server

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const controlKeyDirName = ".artex-keys"

func controlKeyDir(dataDir string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(dataDir)), controlKeyDirName)
}

func canonicalExistingPath(path string) (string, error) {
	path = filepath.Clean(path)
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(path)), nil
}

func validateControlKeyDir(keyDir, dataDir string) error {
	keyDir, err := canonicalExistingPath(keyDir)
	if err != nil {
		return fmt.Errorf("resolve control key directory: %w", err)
	}
	dataDir, err = canonicalExistingPath(dataDir)
	if err != nil {
		return fmt.Errorf("resolve data directory: %w", err)
	}
	keyInfo, keyStatErr := os.Stat(keyDir)
	dataInfo, dataStatErr := os.Stat(dataDir)
	if keyStatErr == nil && dataStatErr == nil && os.SameFile(keyInfo, dataInfo) {
		return fmt.Errorf("control key directory %s must be outside the browsable data directory %s", keyDir, dataDir)
	}
	rel, err := filepath.Rel(dataDir, keyDir)
	if err != nil {
		return fmt.Errorf("compare control key and data directories: %w", err)
	}
	if rel == "." || (rel != ".." && !filepath.IsAbs(rel) && !startsWithParent(rel)) {
		return fmt.Errorf("control key directory %s must be outside the browsable data directory %s", keyDir, dataDir)
	}
	if first := firstExistingPath(keyDir); first != "" {
		for current := first; ; current = filepath.Dir(current) {
			info, statErr := os.Stat(current)
			if statErr == nil && dataStatErr == nil && os.SameFile(info, dataInfo) {
				return fmt.Errorf("control key directory %s must be outside the browsable data directory %s", keyDir, dataDir)
			}
			if current == filepath.Dir(current) {
				break
			}
		}
	}
	return nil
}

func firstExistingPath(path string) string {
	for current := path; ; current = filepath.Dir(current) {
		if _, err := os.Stat(current); err == nil {
			return current
		}
		if current == filepath.Dir(current) {
			return ""
		}
	}
}

func startsWithParent(path string) bool {
	return path == ".." || len(path) > 3 && path[:3] == ".."+string(filepath.Separator)
}

// migrateControlKey preserves an existing key while moving it out of the
// browsable data directory. The destination is created atomically and the legacy
// file is retained as a rollback-compatible copy after the copied bytes have
// been flushed and renamed. It remains in a workspace-denied legacy path.
func migrateControlKey(legacy, destination string) error {
	if filepath.Clean(legacy) == filepath.Clean(destination) {
		return nil
	}
	if _, err := os.Stat(destination); err == nil {
		legacyData, legacyErr := os.ReadFile(legacy)
		if errors.Is(legacyErr, os.ErrNotExist) {
			return nil
		}
		if legacyErr != nil {
			return legacyErr
		}
		destinationData, destinationErr := os.ReadFile(destination)
		if destinationErr != nil {
			return destinationErr
		}
		if !bytes.Equal(legacyData, destinationData) {
			return fmt.Errorf("legacy key %s conflicts with existing destination %s", legacy, destination)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	in, err := os.Open(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(destination), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".control-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, destination); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(destination)); err != nil {
		return err
	}
	return nil
}

func mirrorControlKey(source, legacy string) error {
	if filepath.Clean(source) == filepath.Clean(legacy) {
		return nil
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(legacy), ".control-key-mirror-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, legacy); err != nil {
		return err
	}
	return syncDir(filepath.Dir(legacy))
}

func migrateControlKeys(dataDir, keyDir string) error {
	migrations := []struct {
		name        string
		legacy      string
		destination string
	}{
		{
			name:        "secret encryption key",
			legacy:      filepath.Join(dataDir, "secrets", "secret.key"),
			destination: filepath.Join(keyDir, "secrets", "secret.key"),
		},
		{
			name:        "release signing key",
			legacy:      filepath.Join(dataDir, "release-signing.key"),
			destination: filepath.Join(keyDir, "release-signing.key"),
		},
		{
			name:        "next release signing key",
			legacy:      filepath.Join(dataDir, "release-signing.next.key"),
			destination: filepath.Join(keyDir, "release-signing.next.key"),
		},
	}
	for _, migration := range migrations {
		if err := migrateControlKey(migration.legacy, migration.destination); err != nil {
			return fmt.Errorf("migrate %s: %w", migration.name, err)
		}
	}
	return nil
}
