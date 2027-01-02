package graph

import (
	"context"
	"database/sql"
	"os"
	"strings"

	"github.com/Autumn-27/artex/ext/graph/seed"
)

func parseBool(v string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

func flagEnabled(settings SettingsStore, getenv func(string) string, settingKey, envKey string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	if b, ok := parseBool(getenv(envKey)); ok {
		return b
	}
	if settings != nil {
		if v, ok, err := settings.GetSetting(settingKey); err == nil && ok {
			if b, valid := parseBool(v); valid {
				return b
			}
		}
	}
	return false
}

// AutoSeedTask is the optional task-start hook: when ext.graph.seed.enabled (or
// ARTEX_EXT_GRAPH_SEED_ENABLED) is true it deterministically seeds intents for
// the task's surface map. Default OFF; safe no-op when disabled.
func AutoSeedTask(ctx context.Context, db *sql.DB, settings SettingsStore, getenv func(string) string, taskID, explorationID int64) (seed.Result, bool, error) {
	var res seed.Result
	if db == nil || explorationID <= 0 {
		return res, false, nil
	}
	if !flagEnabled(settings, getenv, "ext.graph.seed.enabled", "ARTEX_EXT_GRAPH_SEED_ENABLED") {
		return res, false, nil
	}
	store := seed.NewSQLStore(db)
	surfaces, err := store.LoadSurfaces(ctx, explorationID, taskID)
	if err != nil {
		return res, true, err
	}
	res, err = seed.NewService(store).Run(ctx, seed.Request{
		ExplorationID: explorationID,
		TaskID:        taskID,
		Surfaces:      surfaces,
		Origin:        "seeder-auto",
	})
	return res, true, err
}
