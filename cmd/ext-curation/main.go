// Command ext-curation provides CLI access to the M3 curation service
// (duplicates, missing-evidence backfill and retest report).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/ext/curation"
)

func main() {
	var (
		taskID = flag.Int64("task", 0, "task id (0 = all tasks)")
		merge  = flag.Bool("merge", false, "mark duplicates as duplicate and backfill missing evidence")
		dryRun = flag.Bool("dry-run", false, "with -merge, only compute the plan")
	)
	flag.Parse()
	ctx := context.Background()
	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dsn: %v\n", err)
		os.Exit(1)
	}
	store, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open db: %v\n", err)
		os.Exit(1)
	}
	svc := curation.NewService(curation.NewSQLStore(store.DB))
	if *merge {
		res, err := svc.MergeAndBackfill(ctx, *taskID, *dryRun)
		if err != nil {
			fmt.Fprintf(os.Stderr, "merge: %v\n", err)
			os.Exit(1)
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
		return
	}
	rep, err := svc.Report(ctx, *taskID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "report: %v\n", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
}
