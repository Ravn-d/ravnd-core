package sqlite

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setupTestDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	// Create a writable database first with a table
	cfg := DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = false

	ctx := context.Background()
	provider, err := NewSQLiteProvider(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to create writable provider: %v", err)
	}

	_, err = provider.GetDB().ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS log_events (
			id TEXT PRIMARY KEY,
			timestamp DATETIME,
			source TEXT,
			severity TEXT,
			message TEXT
		)
	`)
	if err != nil {
		t.Fatalf("failed to create table: %v", err)
	}

	_, err = provider.GetDB().ExecContext(ctx, `
		INSERT INTO log_events (id, timestamp, source, severity, message)
		VALUES ('test-1', datetime('now'), 'test', 'INFO', 'test message')
	`)
	if err != nil {
		t.Fatalf("failed to insert test data: %v", err)
	}

	if err := provider.Close(); err != nil {
		t.Fatalf("failed to close provider: %v", err)
	}
	return dbPath
}

func TestReadOnlyProvider_RejectsWrites(t *testing.T) {
	dbPath := setupTestDB(t)

	cfg := DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = true

	ctx := context.Background()
	provider, err := NewSQLiteProvider(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to create read-only provider: %v", err)
	}
	closeOnCleanup(t, provider)

	_, err = provider.GetDB().ExecContext(ctx,
		"INSERT INTO log_events (id, timestamp, source, severity, message) VALUES ('test-2', datetime('now'), 'test', 'ERROR', 'should fail')")
	if err == nil {
		t.Fatal("expected INSERT to fail on read-only connection, but it succeeded")
	}
}

func TestReadOnlyProvider_AllowsReads(t *testing.T) {
	dbPath := setupTestDB(t)

	cfg := DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = true

	ctx := context.Background()
	provider, err := NewSQLiteProvider(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to create read-only provider: %v", err)
	}
	closeOnCleanup(t, provider)

	var count int64
	err = provider.GetDB().QueryRowContext(ctx, "SELECT COUNT(*) FROM log_events").Scan(&count)
	if err != nil {
		t.Fatalf("expected SELECT to succeed on read-only connection: %v", err)
	}
	if count != 1 {
		t.Errorf("expected 1 row, got %d", count)
	}
}

func TestReadOnlyProvider_SkipsDirectoryCreation(t *testing.T) {
	dir := t.TempDir()
	nonExistentDir := filepath.Join(dir, "nonexistent", "subdir")
	dbPath := filepath.Join(nonExistentDir, "test.db")

	cfg := DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = true

	ctx := context.Background()
	_, err := NewSQLiteProvider(ctx, cfg)
	// Should fail because the directory doesn't exist and we don't create it in read-only mode
	if err == nil {
		t.Fatal("expected read-only provider to fail when database doesn't exist")
	}

	// Verify directory was NOT created
	if _, statErr := os.Stat(nonExistentDir); !os.IsNotExist(statErr) {
		t.Error("expected directory to not be created in read-only mode")
	}
}

func TestReadWriteProvider_Works(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	cfg := DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = false

	ctx := context.Background()
	provider, err := NewSQLiteProvider(ctx, cfg)
	if err != nil {
		t.Fatalf("failed to create read-write provider: %v", err)
	}
	closeOnCleanup(t, provider)

	_, err = provider.GetDB().ExecContext(ctx, "CREATE TABLE test (id INTEGER PRIMARY KEY)")
	if err != nil {
		t.Fatalf("expected CREATE TABLE to succeed on read-write connection: %v", err)
	}
}

func TestStoredTimesWorkWithSQLiteDateFunctions(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "times.db")
	provider, err := NewSQLiteProvider(context.Background(), cfg)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	db := provider.GetDB()
	if _, err := db.Exec("CREATE TABLE t (ts DATETIME)"); err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := db.Exec("INSERT INTO t (ts) VALUES (?)", time.Date(2026, 12, 9, 7, 10, 1, 0, time.UTC)); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var hour sql.NullString
	if err := db.QueryRow("SELECT strftime('%Y-%m-%d %H', ts) FROM t").Scan(&hour); err != nil {
		t.Fatalf("query: %v", err)
	}
	if hour.String != "2026-12-09 07" {
		t.Fatalf("strftime gave %q, want 2026-12-09 07", hour.String)
	}
}

func closeOnCleanup(t *testing.T, provider *SQLiteProvider) {
	t.Helper()
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("failed to close provider: %v", err)
		}
	})
}
