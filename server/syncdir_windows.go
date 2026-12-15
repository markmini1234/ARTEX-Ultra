//go:build windows

package server

// Windows does not provide portable directory fsync semantics through os.File.
// Key file contents are still flushed before the atomic rename.
func syncDir(string) error { return nil }
