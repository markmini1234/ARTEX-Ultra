package interop

import (
	"context"
	"database/sql"
	_ "embed"
)

//go:embed schema.sql
var SchemaSQL string

// SchemaExecer is the minimal subset of *sql.DB / *sql.Conn needed to apply
// the interop extension schema.
type SchemaExecer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// EnsureSchema applies ext/interop/schema.sql. All statements are idempotent,
// so it is safe to call on every module Init or CLI invocation.
func EnsureSchema(ctx context.Context, execer SchemaExecer) error {
	_, err := execer.ExecContext(ctx, SchemaSQL)
	return err
}
