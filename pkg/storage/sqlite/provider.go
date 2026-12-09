package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	_ "modernc.org/sqlite" // Pure Go SQLite driver
)

// SQLiteProvider implements database.ConnectionProvider for SQLite
type SQLiteProvider struct {
	db     *sql.DB
	gorm   *gorm.DB
	config Config
	mu     sync.RWMutex
	closed bool
}

// NewSQLiteProvider creates a new SQLite database provider
func NewSQLiteProvider(ctx context.Context, cfg Config) (*SQLiteProvider, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	if !cfg.ReadOnly {
		if err := cfg.EnsureDirectory(); err != nil {
			return nil, fmt.Errorf("failed to create database directory: %w", err)
		}
	}

	// Open raw database connection using modernc.org/sqlite
	db, err := sql.Open("sqlite", cfg.DSN())
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Configure connection pool (SQLite works best with limited connections)
	db.SetMaxOpenConns(cfg.MaxOpenConns)
	db.SetMaxIdleConns(1)

	gormDB, err := prepareConnection(ctx, db, cfg)
	if err != nil {
		return nil, errors.Join(err, db.Close())
	}

	provider := &SQLiteProvider{
		db:     db,
		gorm:   gormDB,
		config: cfg,
	}

	return provider, nil
}

func prepareConnection(ctx context.Context, db *sql.DB, cfg Config) (*gorm.DB, error) {
	for _, pragma := range cfg.PragmaStatements() {
		if _, err := db.ExecContext(ctx, pragma); err != nil {
			return nil, fmt.Errorf("failed to execute pragma %q: %w", pragma, err)
		}
	}

	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	gormDB, err := gorm.Open(sqlite.Dialector{
		Conn: db,
	}, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open GORM connection: %w", err)
	}
	return gormDB, nil
}

// GetGORM returns the GORM database instance for ORM operations
// This satisfies the database.ConnectionProvider interface
func (p *SQLiteProvider) GetGORM() *gorm.DB {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.gorm
}

// GetDB returns the raw sql.DB instance for direct SQL operations
// Use this for operations that need raw SQL or when GORM overhead is unnecessary
func (p *SQLiteProvider) GetDB() *sql.DB {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.db
}

// GetPool returns nil as SQLite doesn't use pgxpool
// This is for interface compatibility with PostgreSQL provider
func (p *SQLiteProvider) GetPool() interface{} {
	return nil
}

// Close closes all database connections
func (p *SQLiteProvider) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.closed {
		return nil
	}

	p.closed = true

	if p.db == nil {
		return nil
	}

	var checkpointErr error
	if p.config.WALMode && !p.config.ReadOnly {
		if _, err := p.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
			checkpointErr = fmt.Errorf("SQLiteProvider.Close: checkpoint: %w", err)
		}
	}
	if err := p.db.Close(); err != nil {
		return errors.Join(checkpointErr, fmt.Errorf("SQLiteProvider.Close: %w", err))
	}
	return checkpointErr
}

// IsClosed returns true if the provider has been closed
func (p *SQLiteProvider) IsClosed() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.closed
}

// Migrate runs database migrations using GORM AutoMigrate
func (p *SQLiteProvider) Migrate(models ...interface{}) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return fmt.Errorf("provider is closed")
	}

	if err := p.gorm.AutoMigrate(models...); err != nil {
		return fmt.Errorf("SQLiteProvider.Migrate: %w", err)
	}
	return nil
}

// RunMigrations executes the embedded SQL migrations
func (p *SQLiteProvider) RunMigrations(ctx context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return fmt.Errorf("provider is closed")
	}

	// Create migrations table if not exists
	_, err := p.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)
	`)
	if err != nil {
		return fmt.Errorf("failed to create migrations table: %w", err)
	}

	applied, err := p.appliedMigrations(ctx)
	if err != nil {
		return err
	}

	for _, m := range migrations {
		if applied[m.Version] {
			continue
		}
		if err := p.applyMigration(ctx, m); err != nil {
			return err
		}
	}

	return nil
}

func (p *SQLiteProvider) appliedMigrations(ctx context.Context) (applied map[int]bool, err error) {
	rows, err := p.db.QueryContext(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, fmt.Errorf("failed to query migrations: %w", err)
	}
	defer closer.Join(&err, rows, "migration rows")

	applied = make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("failed to scan migration version: %w", err)
		}
		applied[version] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read migration versions: %w", err)
	}
	return applied, nil
}

func (p *SQLiteProvider) applyMigration(ctx context.Context, m Migration) error {
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction for migration %d: %w", m.Version, err)
	}

	if _, err := tx.ExecContext(ctx, m.Up); err != nil {
		return rollback(tx, fmt.Errorf("failed to apply migration %d: %w", m.Version, err))
	}

	if _, err := tx.ExecContext(ctx, "INSERT INTO schema_migrations (version) VALUES (?)", m.Version); err != nil {
		return rollback(tx, fmt.Errorf("failed to record migration %d: %w", m.Version, err))
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit migration %d: %w", m.Version, err)
	}
	return nil
}

func rollback(tx *sql.Tx, cause error) error {
	if err := tx.Rollback(); err != nil {
		return errors.Join(cause, fmt.Errorf("rollback: %w", err))
	}
	return cause
}

// Stats returns database statistics
func (p *SQLiteProvider) Stats() sql.DBStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.db == nil {
		return sql.DBStats{}
	}
	return p.db.Stats()
}

// Checkpoint performs a WAL checkpoint to ensure durability
func (p *SQLiteProvider) Checkpoint(ctx context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return fmt.Errorf("provider is closed")
	}

	if !p.config.WALMode {
		return nil
	}

	_, err := p.db.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
	if err != nil {
		return fmt.Errorf("SQLiteProvider.Checkpoint: %w", err)
	}
	return nil
}

// Vacuum runs the VACUUM command to optimize database file size
func (p *SQLiteProvider) Vacuum(ctx context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return fmt.Errorf("provider is closed")
	}

	_, err := p.db.ExecContext(ctx, "VACUUM")
	if err != nil {
		return fmt.Errorf("SQLiteProvider.Vacuum: %w", err)
	}
	return nil
}

// Analyze updates statistics for the query optimizer
func (p *SQLiteProvider) Analyze(ctx context.Context) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	if p.closed {
		return fmt.Errorf("provider is closed")
	}

	_, err := p.db.ExecContext(ctx, "ANALYZE")
	if err != nil {
		return fmt.Errorf("SQLiteProvider.Analyze: %w", err)
	}
	return nil
}
