package sqlite

import (
	"fmt"
	"os"
	"path/filepath"
)

// Config holds SQLite-specific configuration
type Config struct {
	// Path to the SQLite database file
	Path string `json:"path" yaml:"path"`

	// WALMode enables Write-Ahead Logging for better concurrency
	WALMode bool `json:"wal_mode" yaml:"wal_mode"`

	// BusyTimeout in milliseconds to wait when the database is locked
	BusyTimeout int `json:"busy_timeout" yaml:"busy_timeout"`

	// MaxOpenConns sets the maximum number of open connections
	MaxOpenConns int `json:"max_open_conns" yaml:"max_open_conns"`

	// CacheSize in kilobytes for SQLite's page cache
	CacheSize int `json:"cache_size" yaml:"cache_size"`

	// ForeignKeys enables foreign key constraint enforcement
	ForeignKeys bool `json:"foreign_keys" yaml:"foreign_keys"`

	// AutoVacuum enables automatic database maintenance
	AutoVacuum string `json:"auto_vacuum" yaml:"auto_vacuum"`

	// SynchronousMode controls durability vs performance
	// Options: "OFF", "NORMAL", "FULL", "EXTRA"
	SynchronousMode string `json:"synchronous_mode" yaml:"synchronous_mode"`

	// ReadOnly opens the database in read-only mode at the driver level
	ReadOnly bool `json:"read_only" yaml:"read_only"`
}

// DefaultConfig returns a production-ready SQLite configuration
func DefaultConfig() Config {
	return Config{
		Path:            "./data/ravnd.db",
		WALMode:         true,
		BusyTimeout:     5000,
		MaxOpenConns:    1, // SQLite works best with single writer
		CacheSize:       64000,
		ForeignKeys:     true,
		AutoVacuum:      "INCREMENTAL",
		SynchronousMode: "NORMAL",
	}
}

// Validate ensures the configuration is valid
func (c *Config) Validate() error {
	if c.Path == "" {
		return fmt.Errorf("database path cannot be empty")
	}

	if c.BusyTimeout < 0 {
		return fmt.Errorf("busy timeout cannot be negative")
	}

	if c.MaxOpenConns < 1 {
		c.MaxOpenConns = 1
	}

	validSyncModes := map[string]bool{
		"OFF": true, "NORMAL": true, "FULL": true, "EXTRA": true,
	}
	if c.SynchronousMode != "" && !validSyncModes[c.SynchronousMode] {
		return fmt.Errorf("invalid synchronous mode: %s", c.SynchronousMode)
	}

	validAutoVacuum := map[string]bool{
		"NONE": true, "FULL": true, "INCREMENTAL": true,
	}
	if c.AutoVacuum != "" && !validAutoVacuum[c.AutoVacuum] {
		return fmt.Errorf("invalid auto_vacuum mode: %s", c.AutoVacuum)
	}

	return nil
}

// EnsureDirectory creates the parent directory for the database file if needed
func (c *Config) EnsureDirectory() error {
	dir := filepath.Dir(c.Path)
	if dir == "" || dir == "." {
		return nil
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create database directory %s: %w", dir, err)
	}
	return nil
}

// DSN returns the data source name for connecting to SQLite
func (c *Config) DSN() string {
	params := "_time_format=sqlite"
	if c.ReadOnly {
		params = "mode=ro&" + params
	}
	return c.Path + "?" + params
}

// PragmaStatements returns the PRAGMA statements to configure SQLite
func (c *Config) PragmaStatements() []string {
	pragmas := []string{}

	if c.ReadOnly {
		pragmas = append(pragmas, "PRAGMA query_only=ON")
	}

	// WAL, synchronous, and auto_vacuum require write access
	if !c.ReadOnly && c.WALMode {
		pragmas = append(pragmas, "PRAGMA journal_mode=WAL")
	}

	if c.BusyTimeout > 0 {
		pragmas = append(pragmas, fmt.Sprintf("PRAGMA busy_timeout=%d", c.BusyTimeout))
	}

	if c.CacheSize > 0 {
		pragmas = append(pragmas, fmt.Sprintf("PRAGMA cache_size=-%d", c.CacheSize))
	}

	if c.ForeignKeys {
		pragmas = append(pragmas, "PRAGMA foreign_keys=ON")
	}

	if !c.ReadOnly && c.SynchronousMode != "" {
		pragmas = append(pragmas, fmt.Sprintf("PRAGMA synchronous=%s", c.SynchronousMode))
	}

	if !c.ReadOnly && c.AutoVacuum != "" {
		pragmas = append(pragmas, fmt.Sprintf("PRAGMA auto_vacuum=%s", c.AutoVacuum))
	}

	return pragmas
}
