package settings_test

import (
	"path/filepath"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/settings"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

func TestSettingIsKeptAndCanBeChanged(t *testing.T) {
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "settings.db")
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	store := settings.NewStore(provider.GetDB())

	if value, found, err := store.Get(t.Context(), "retention_days"); err != nil || found || value != "" {
		t.Fatalf("a setting that was never set must be reported as missing, got %q, %v, %v", value, found, err)
	}
	for _, want := range []string{"90", "30"} {
		if err := store.Set(t.Context(), "retention_days", want); err != nil {
			t.Fatalf("set: %v", err)
		}
		if value, found, err := store.Get(t.Context(), "retention_days"); err != nil || !found || value != want {
			t.Fatalf("want %q back, got %q, %v, %v", want, value, found, err)
		}
	}
	if _, found, err := store.Get(t.Context(), "other"); err != nil || found {
		t.Fatalf("settings must not leak into each other, got %v, %v", found, err)
	}
}
