package recon

import (
	"context"
	"database/sql"
	"net"
	"strings"
)

// ScopeChecker enforces target scope before a recon job runs.
type ScopeChecker interface {
	Allowed(ctx context.Context, target, taskID string, companyID int64) (bool, error)
}

// AllowAllScope permits every target (tests/dev).
type AllowAllScope struct{}

func (AllowAllScope) Allowed(context.Context, string, string, int64) (bool, error) {
	return true, nil
}

// SQLScopeChecker enforces company_scope domain/ip/cidr rules. When a company
// is specified but has no scope rules, access is denied (deny by default).
type SQLScopeChecker struct{ db *sql.DB }

func NewSQLScopeChecker(db *sql.DB) *SQLScopeChecker { return &SQLScopeChecker{db: db} }

func (s *SQLScopeChecker) Allowed(ctx context.Context, target, taskID string, companyID int64) (bool, error) {
	if companyID <= 0 {
		return true, nil
	}
	if s == nil || s.db == nil {
		return false, nil
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(value,'')
FROM company_scope WHERE company_id=$1`, companyID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	host := NormalizeHost(target)
	ip := net.ParseIP(host)
	if ip == nil {
		if uHost := NormalizeHost(target); uHost != "" {
			host = uHost
		}
	}
	count := 0
	for rows.Next() {
		var kind, domain, cidr, value string
		if err := rows.Scan(&kind, &domain, &cidr, &value); err != nil {
			return false, err
		}
		count++
		kind = strings.ToLower(kind)
		switch kind {
		case "domain":
			d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
			if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
				return true, nil
			}
		case "ip":
			if ip != nil && ip.Equal(net.ParseIP(strings.TrimSpace(value))) {
				return true, nil
			}
			if ip != nil && ip.Equal(net.ParseIP(strings.TrimSpace(cidr))) {
				return true, nil
			}
			if host == strings.TrimSpace(value) {
				return true, nil
			}
		case "cidr":
			_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
			if err == nil && ip != nil && n.Contains(ip) {
				return true, nil
			}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if count == 0 {
		return false, nil
	}
	return false, nil
}
