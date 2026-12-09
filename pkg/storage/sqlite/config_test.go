package sqlite

import (
	"strings"
	"testing"
)

func TestDSN_ReadOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Path = "/tmp/test.db"
	cfg.ReadOnly = true

	dsn := cfg.DSN()
	if !strings.Contains(dsn, "mode=ro") {
		t.Errorf("expected DSN to request read-only mode, got %s", dsn)
	}
	if !strings.Contains(dsn, "_time_format=sqlite") {
		t.Errorf("expected DSN to write SQLite time format, got %s", dsn)
	}
}

func TestDSN_ReadWrite(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Path = "/tmp/test.db"
	cfg.ReadOnly = false

	dsn := cfg.DSN()
	if strings.Contains(dsn, "?mode=ro") {
		t.Errorf("expected DSN without ?mode=ro for read-write, got %s", dsn)
	}
	if dsn != "/tmp/test.db?_time_format=sqlite" {
		t.Errorf("expected the path with only the time format, got %s", dsn)
	}
}

func TestPragmaStatements_ReadOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ReadOnly = true

	pragmas := cfg.PragmaStatements()

	hasQueryOnly := false
	hasWAL := false
	hasSynchronous := false
	hasAutoVacuum := false

	for _, p := range pragmas {
		if strings.Contains(p, "query_only=ON") {
			hasQueryOnly = true
		}
		if strings.Contains(p, "journal_mode=WAL") {
			hasWAL = true
		}
		if strings.Contains(p, "synchronous=") {
			hasSynchronous = true
		}
		if strings.Contains(p, "auto_vacuum=") {
			hasAutoVacuum = true
		}
	}

	if !hasQueryOnly {
		t.Error("expected PRAGMA query_only=ON in read-only mode")
	}
	if hasWAL {
		t.Error("should not set journal_mode=WAL in read-only mode")
	}
	if hasSynchronous {
		t.Error("should not set synchronous in read-only mode")
	}
	if hasAutoVacuum {
		t.Error("should not set auto_vacuum in read-only mode")
	}
}

func TestPragmaStatements_ReadWrite(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ReadOnly = false

	pragmas := cfg.PragmaStatements()

	hasQueryOnly := false
	hasWAL := false

	for _, p := range pragmas {
		if strings.Contains(p, "query_only") {
			hasQueryOnly = true
		}
		if strings.Contains(p, "journal_mode=WAL") {
			hasWAL = true
		}
	}

	if hasQueryOnly {
		t.Error("should not have query_only in read-write mode")
	}
	if !hasWAL {
		t.Error("expected journal_mode=WAL in read-write mode")
	}
}

func TestPragmaStatements_ReadOnlyKeepsSafePragmas(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ReadOnly = true

	pragmas := cfg.PragmaStatements()

	hasBusyTimeout := false
	hasCacheSize := false
	hasForeignKeys := false

	for _, p := range pragmas {
		if strings.Contains(p, "busy_timeout=") {
			hasBusyTimeout = true
		}
		if strings.Contains(p, "cache_size=") {
			hasCacheSize = true
		}
		if strings.Contains(p, "foreign_keys=ON") {
			hasForeignKeys = true
		}
	}

	if !hasBusyTimeout {
		t.Error("read-only mode should keep busy_timeout pragma")
	}
	if !hasCacheSize {
		t.Error("read-only mode should keep cache_size pragma")
	}
	if !hasForeignKeys {
		t.Error("read-only mode should keep foreign_keys pragma")
	}
}
