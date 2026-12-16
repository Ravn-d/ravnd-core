package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize the local database",
	Long: `Initialize the local SQLite database with the required schema.

This creates the database file and runs all migrations.
Run this once before using 'ravnd start'.`,
	RunE: runInit,
}

func runInit(cmd *cobra.Command, _ []string) (err error) {
	ctx := cmd.Context()
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	w.Printf("Initializing Ravnd database at: %s\n", dbPath)

	provider, err := openProvider(ctx, false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	w.Println("Running migrations...")
	if err := provider.RunMigrations(ctx); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}

	w.Println("Database initialized successfully!")
	w.Printf("  Path: %s\n", dbPath)
	w.Printf("  WAL mode: enabled\n")
	w.Printf("  Schema version: %d\n", sqlite.GetLatestVersion())
	return nil
}

var startCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the ravnd server",
	Long: `Start the ravnd server.

This starts one HTTPS server on --port (default 8080) with:
  - POST /api/v1/logs/ingest   log ingest for agents (needs an agent token)
  - POST /api/v1/agents/enroll  a new agent changes a join code for its token
  - GET  /api/v1/status        server status (needs an agent token)
  - GET  /health               health check

Your own detection rules are read from --rules-dir, or from the rules folder
next to the database when it exists. 'ravnd rules reload' makes the running
server read them again without a restart.

TLS is on by default. Agents pin the certificate fingerprint that is shown
at start-up and by 'ravnd tls fingerprint'. Use --no-tls only for local
debugging.`,
	RunE: runStart,
}

var (
	startPort   int
	startNoTLS  bool
	startTLSDir string
)

func runStart(cmd *cobra.Command, _ []string) (err error) {
	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	w.Println("Starting Ravnd...")

	provider, err := openProvider(ctx, false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	w.Println("Checking database schema...")
	if err := provider.RunMigrations(ctx); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}

	tlsConfig, scheme, err := serverTLS(w)
	if err != nil {
		return err
	}

	loaded, err := loadRules()
	if err != nil {
		return err
	}
	sel, err := readSelection(ctx, provider.GetDB())
	if err != nil {
		return err
	}
	all := len(loaded)
	loaded = sel.Filter(loaded)
	w.Printf("  Detection rules: %d of %d on\n", len(loaded), all)

	app := NewApp(provider, AppConfig{
		Port:      startPort,
		Logger:    log.New(cmd.OutOrStdout(), "", 0),
		TLS:       tlsConfig,
		Rules:     loaded,
		LoadRules: rulesLoader(),
	})

	if err := app.Start(ctx); err != nil {
		return fmt.Errorf("failed to start application: %w", err)
	}
	if err := writeListenPort(startPort); err != nil {
		w.Printf("Warning: %v\n", err)
	}
	serverLog := log.New(cmd.OutOrStdout(), "", 0)
	defer serveReloadSignals(ctx, app, serverLog)()
	if stopControl, err := serveControl(app, serverLog); err != nil {
		w.Printf("Warning: %v\n", err)
	} else {
		defer stopControl()
	}

	w.Println("Ravnd started successfully!")
	w.Printf("  Database: %s\n", dbPath)
	w.Printf("  API: %s://localhost:%d\n", scheme, startPort)
	w.Println("\nPress Ctrl+C to stop...")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	w.Println("\nShutting down...")
	return app.Stop(ctx)
}

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show database and log statistics",
	Long: `Show the database path and connection counts, the number of stored
log events, and the timestamp of the newest event.`,
	RunE: runStatus,
}

func runStatus(cmd *cobra.Command, _ []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return fmt.Errorf("database not accessible: %w", err)
	}
	defer closer.Join(&err, provider, "database")

	stats := provider.Stats()

	var logCount int64
	if err := provider.GetGORM().Table("log_events").Count(&logCount).Error; err != nil {
		logCount = -1
	}

	var latestLog struct {
		Timestamp string
	}
	if err := provider.GetGORM().Table("log_events").Select("timestamp").
		Order("timestamp DESC").Limit(1).Scan(&latestLog).Error; err != nil {
		latestLog.Timestamp = ""
	}

	logs := map[string]interface{}{
		"total_count": logCount,
		"latest":      latestLog.Timestamp,
	}

	status := map[string]interface{}{
		"database": map[string]interface{}{
			"path":             dbPath,
			"open_connections": stats.OpenConnections,
			"in_use":           stats.InUse,
			"idle":             stats.Idle,
		},
		"logs": logs,
	}

	return outputResults(cmd.OutOrStdout(), status, chosenFormat(cmd.OutOrStdout()))
}

var searchCmd = &cobra.Command{
	Use:   "search <query>",
	Short: "Search stored logs by label and text",
	Long: `Search stored log events with a small LogQL-style filter.

Filters:
  {field="value"}    field equals value
  {field!="value"}   field does not equal value
  {field=~"text"}    field contains text
  |= "text"          message contains text

Fields: level, host, source, msg, user, user_id, ip, event_type, risk_score, process

Examples:
  ravnd search '{process="sshd"}'
  ravnd search '{level="critical"}' --range 7d --limit 50
  ravnd search '{user="root"} |= "Failed password"'`,
	Args: cobra.ExactArgs(1),
	RunE: runSearch,
}

var (
	searchLimit     int
	searchTimeRange string
)

func runSearch(cmd *cobra.Command, args []string) (err error) {
	ctx := cmd.Context()

	provider, err := openProvider(ctx, false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	results, err := NewQueryExecutor(provider).Execute(ctx, args[0], searchLimit, searchTimeRange)
	if err != nil {
		return fmt.Errorf("search failed: %w", err)
	}

	return outputResults(cmd.OutOrStdout(), results, chosenFormat(cmd.OutOrStdout()))
}

func tlsDir() string {
	if startTLSDir != "" {
		return startTLSDir
	}
	return filepath.Join(filepath.Dir(dbPath), "tls")
}

func certificateHosts() []string {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if name, err := os.Hostname(); err == nil {
		hosts = append(hosts, name)
	}
	return hosts
}

func serverTLS(w *textout.Writer) (*tls.Config, string, error) {
	if startNoTLS {
		w.Println("WARNING: TLS is off. Agents send logs and tokens in plain text. Use --no-tls only for local debugging.")
		return nil, "http", nil
	}
	cert, fingerprint, err := tlscert.LoadOrCreate(tlsDir(), certificateHosts())
	if err != nil {
		return nil, "", fmt.Errorf("prepare TLS certificate: %w", err)
	}
	w.Printf("  TLS certificate: %s\n", tlsDir())
	w.Printf("  TLS fingerprint: %s\n", fingerprint)
	w.Println("  Put the fingerprint in each agent config as \"tls_fingerprint\".")
	return tlscert.ServerConfig(cert), "https", nil
}
