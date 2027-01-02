// Package ext owns the append-only extension schema shared by all ext/*
// modules. It is intentionally dependency-free so db/db.go can import it
// without creating a cycle.
package ext

import (
	"context"
	"database/sql"
	_ "embed"
)

//go:embed schema.sql
var SchemaSQL string

// SchemaExecer is the minimal subset of *sql.Conn / *sql.DB used to apply the
// extension schema.
type SchemaExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// ApplySchema applies ext/schema.sql. All statements are idempotent
// (CREATE TABLE/INDEX IF NOT EXISTS, INSERT ... ON CONFLICT DO NOTHING), so it
// is safe to run on every startup after the upstream schema.
func ApplySchema(ctx context.Context, execer SchemaExecer) error {
	_, err := execer.ExecContext(ctx, SchemaSQL)
	return err
}
