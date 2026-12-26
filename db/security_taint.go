package db

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
)

// MarkUntrustedScope persists sticky untrusted-content provenance. The scope is
// namespaced by the guard (task:... or conversation:...).
func (d *DB) MarkUntrustedScope(scope, reason string) error {
	var ownerTable string
	var ownerID int64
	switch {
	case strings.HasPrefix(scope, "task:"):
		ownerTable = "tasks"
		ownerID, _ = strconv.ParseInt(strings.TrimPrefix(scope, "task:"), 10, 64)
	case strings.HasPrefix(scope, "conversation:"):
		ownerTable = "conversations"
		ownerID, _ = strconv.ParseInt(strings.TrimPrefix(scope, "conversation:"), 10, 64)
	default:
		return errors.New("invalid untrusted-content scope")
	}
	if ownerID <= 0 {
		return errors.New("invalid untrusted-content scope owner")
	}
	query := `
INSERT INTO security_untrusted_scopes(scope, reason)
SELECT $1, $2 WHERE EXISTS (SELECT 1 FROM ` + ownerTable + ` WHERE id=$3)
ON CONFLICT (scope) DO UPDATE SET reason=EXCLUDED.reason, updated_at=NOW()`
	result, err := d.Exec(query, scope, reason, ownerID)
	if err != nil {
		return err
	}
	if rows, rowsErr := result.RowsAffected(); rowsErr != nil {
		return rowsErr
	} else if rows == 0 {
		return errors.New("untrusted-content scope owner no longer exists")
	}
	return err
}

func (d *DB) GetUntrustedScope(scope string) (bool, string, error) {
	var reason string
	err := d.QueryRow(`SELECT reason FROM security_untrusted_scopes WHERE scope=$1`, scope).Scan(&reason)
	if err == sql.ErrNoRows {
		return false, "", nil
	}
	return err == nil, reason, err
}

func (d *DB) ClearUntrustedScope(scope string) error {
	_, err := d.Exec(`DELETE FROM security_untrusted_scopes WHERE scope=$1`, scope)
	return err
}
