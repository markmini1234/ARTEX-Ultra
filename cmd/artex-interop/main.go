// Command artex-interop runs M9 interop tasks from the CLI: OpenHack triage
// (no database), OpenHack import into ARTEX PostgreSQL, pente context reading
// and pente export from ARTEX.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	interop "github.com/Autumn-27/artex/ext/interop"
	"github.com/Autumn-27/artex/ext/interop/openhack"
	"github.com/Autumn-27/artex/ext/interop/pente"
	_ "github.com/jackc/pgx/v5/stdlib"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "openhack-triage":
		err = runOpenHackTriage(args)
	case "openhack-import":
		err = runOpenHackImport(args)
	case "pente-context":
		err = runPenteContext(args)
	case "pente-export":
		err = runPenteExport(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Usage: artex-interop <subcommand> [flags]

Subcommands:
  openhack-triage --dir DIR [--dir DIR...] [--json]
  openhack-import --dir DIR [--dsn PGDSN] [--company-prefix P] [--dry-run]
  pente-context --db PATH --target X [--json] [--limit N]
  pente-export --dsn PGDSN --pente-db PATH [--target X] [--ndjson]
`)
}

func runOpenHackTriage(args []string) error {
	fs := flag.NewFlagSet("openhack-triage", flag.ContinueOnError)
	var dirs stringSliceFlag
	fs.Var(&dirs, "dir", "OpenHack engagement/run/report dir or file (repeatable/comma separated)")
	asJSON := fs.Bool("json", false, "output JSON report instead of markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := append([]string(dirs), fs.Args()...)
	if len(paths) == 0 {
		return fmt.Errorf("--dir is required")
	}
	report, _, err := openhack.TriagePaths(paths...)
	if err != nil {
		return err
	}
	if *asJSON {
		raw, err := report.JSON()
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Print(report.RenderMarkdown())
	return nil
}

func runOpenHackImport(args []string) error {
	fs := flag.NewFlagSet("openhack-import", flag.ContinueOnError)
	var dirs stringSliceFlag
	fs.Var(&dirs, "dir", "OpenHack engagement/run/report dir or file (repeatable/comma separated)")
	dsn := fs.String("dsn", "", "ARTEX PostgreSQL DSN")
	prefix := fs.String("company-prefix", "openhack", "company nkey/name prefix for imported engagements")
	dryRun := fs.Bool("dry-run", false, "triage/plan only, no database writes")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := append([]string(dirs), fs.Args()...)
	if len(paths) == 0 {
		return fmt.Errorf("--dir is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var db *sql.DB
	if !*dryRun {
		if strings.TrimSpace(*dsn) == "" {
			return fmt.Errorf("--dsn is required unless --dry-run is set")
		}
		var err error
		db, err = sql.Open("pgx", *dsn)
		if err != nil {
			return err
		}
		defer db.Close()
		if err := db.PingContext(ctx); err != nil {
			return fmt.Errorf("connect postgres: %w", err)
		}
		if err := interop.EnsureSchema(ctx, db); err != nil {
			return fmt.Errorf("apply interop schema: %w", err)
		}
	}
	res, err := openhack.ImportPaths(ctx, db, paths, openhack.ImportOptions{
		CompanyPrefix: *prefix,
		DryRun:        *dryRun,
	})
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}

func runPenteContext(args []string) error {
	fs := flag.NewFlagSet("pente-context", flag.ContinueOnError)
	dbPath := fs.String("db", "", "pente SQLite database path (opened read-only)")
	target := fs.String("target", "", "target/domain/program handle")
	limit := fs.Int("limit", 20, "max items per table")
	asJSON := fs.Bool("json", false, "output JSON context")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dbPath) == "" || strings.TrimSpace(*target) == "" {
		return fmt.Errorf("--db and --target are required")
	}
	reader, err := pente.OpenReadOnly(*dbPath)
	if err != nil {
		return err
	}
	defer reader.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pctx, err := reader.Context(ctx, *target, pente.ContextOptions{Limit: *limit})
	if err != nil {
		return err
	}
	if *asJSON {
		raw, err := pctx.JSON()
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	fmt.Print(pctx.RenderMarkdown())
	return nil
}

func runPenteExport(args []string) error {
	fs := flag.NewFlagSet("pente-export", flag.ContinueOnError)
	dsn := fs.String("dsn", "", "ARTEX PostgreSQL DSN")
	penteDB := fs.String("pente-db", "", "explicit writable pente SQLite database path (never the replica)")
	target := fs.String("target", "", "optional target filter")
	ndjson := fs.Bool("ndjson", false, "print exported bundle as NDJSON to stdout instead of summary JSON")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dsn) == "" {
		return fmt.Errorf("--dsn is required")
	}
	if strings.TrimSpace(*penteDB) == "" && !*ndjson {
		return fmt.Errorf("--pente-db is required (explicit writable pente database path)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	db, err := sql.Open("pgx", *dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return fmt.Errorf("connect postgres: %w", err)
	}
	if err := interop.EnsureSchema(ctx, db); err != nil {
		return fmt.Errorf("apply interop schema: %w", err)
	}
	bundle, err := pente.ReadARTEX(ctx, db, *target)
	if err != nil {
		return err
	}
	if *ndjson {
		raw, err := pente.NDJSONBytes(bundle)
		if err != nil {
			return err
		}
		_, _ = os.Stdout.Write(raw)
		return nil
	}
	nFindings, nDead, err := pente.WriteSQLite(ctx, *penteDB, bundle)
	if err != nil {
		return err
	}
	if err := pente.RecordPenteLinks(ctx, db, *penteDB, *target, bundle); err != nil {
		return fmt.Errorf("record interop links: %w", err)
	}
	out := map[string]any{
		"schema":              "artex.interop.pente.export.result.v1",
		"pente_db":            *penteDB,
		"target":              *target,
		"findings_written":    nFindings,
		"dead_ends_written":   nDead,
		"findings_in_bundle":  len(bundle.Findings),
		"dead_ends_in_bundle": len(bundle.DeadEnds),
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(raw))
	return nil
}
