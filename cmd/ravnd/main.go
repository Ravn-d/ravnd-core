package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

var (
	cfgFile      string
	dbPath       string
	outputFormat string
	verbose      bool

	version   = "0.1.0"
	commit    = "unknown"
	buildDate = "unknown"
)

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:          "ravnd",
	SilenceUsage: true,
	Short:        "Ravnd Node - Non-custodial Security Log Analysis",
	Long: `Ravnd collects security logs from your machines and keeps them on your own hardware.

Ravnd agents send logs to this server over TLS with a per-agent token.
Ravnd parses them and stores them in a local SQLite database. You search
them from the command line, or from an AI assistant through MCP
(Model Context Protocol). Your logs do not leave your machine.

Features:
  - Local SQLite storage
  - Log ingest from ravnd agents (pinned TLS, one token per agent)
  - Parsers for syslog, journald, nginx and Suricata logs
  - Label and text search from the command line
  - MCP server for AI assistants
  - Optional telemetry: off by default, sends only aggregate counts`,
	Version: fmt.Sprintf("%s (commit: %s, built: %s)", version, commit, buildDate),
}

func openProvider(ctx context.Context, readOnly bool) (*sqlite.SQLiteProvider, error) {
	cfg := sqlite.DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = readOnly
	provider, err := sqlite.NewSQLiteProvider(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", dbPath, err)
	}
	return provider, nil
}

func outputResults(out io.Writer, data interface{}, format string) error {
	switch format {
	case "json":
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(data); err != nil {
			return fmt.Errorf("encode JSON output: %w", err)
		}
		return nil
	case "table":
		return outputTable(out, data)
	default:
		return fmt.Errorf("unsupported output format: %s", format)
	}
}

func outputTable(out io.Writer, data interface{}) error {
	w := textout.New(out)
	switch v := data.(type) {
	case []map[string]interface{}:
		for i, item := range v {
			w.Printf("--- Entry %d ---\n", i+1)
			printFields(w, "  ", item)
		}
	case map[string]interface{}:
		printNestedFields(w, v)
	default:
		w.Printf("%+v\n", data)
	}
	return w.Close()
}

func printFields(w *textout.Writer, indent string, fields map[string]interface{}) {
	for key, value := range fields {
		w.Printf("%s%-20s: %v\n", indent, key, value)
	}
}

func printNestedFields(w *textout.Writer, fields map[string]interface{}) {
	for key, value := range fields {
		nested, ok := value.(map[string]interface{})
		if !ok {
			w.Printf("%-20s: %v\n", key, value)
			continue
		}
		w.Printf("%s:\n", key)
		printFields(w, "  ", nested)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	rootCmd.PersistentFlags().StringVar(&dbPath, "db-path", "./data/ravnd.db", "path to SQLite database")
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "json", "output format (json|table)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")

	rootCmd.AddCommand(initCmd)

	startCmd.Flags().IntVar(&startPort, "port", 8080, "API server port")
	startCmd.Flags().BoolVar(&startTelemetry, "telemetry", false, "enable opt-in telemetry to Ravnd cloud")
	startCmd.Flags().BoolVar(&startTelemetryDebug, "telemetry-debug", false, "print telemetry payloads (debug)")
	startCmd.Flags().BoolVar(&startNoTLS, "no-tls", false, "serve plain HTTP (local debugging only)")
	startCmd.Flags().StringVar(&startTLSDir, "tls-dir", "", "directory for the TLS certificate (default: tls next to the database)")
	rootCmd.AddCommand(startCmd)

	rootCmd.AddCommand(stopCmd)

	rootCmd.AddCommand(statusCmd)

	searchCmd.Flags().IntVar(&searchLimit, "limit", 100, "maximum number of results")
	searchCmd.Flags().StringVar(&searchTimeRange, "range", "24h", "time range (e.g., 1h, 24h, 7d)")
	rootCmd.AddCommand(searchCmd)

	authCmd.AddCommand(authLoginCmd)
	authCmd.AddCommand(authStatusCmd)
	authCmd.AddCommand(authLogoutCmd)
	rootCmd.AddCommand(authCmd)

	mcpStartCmd.Flags().StringVar(&mcpTransport, "transport", "stdio", "transport type (stdio|http)")
	mcpStartCmd.Flags().BoolVar(&mcpReadOnly, "read-only", true, "read-only mode (no remediation)")
	mcpCmd.AddCommand(mcpSetupCmd)
	mcpCmd.AddCommand(mcpStartCmd)
	mcpCmd.AddCommand(mcpStatusCmd)
	rootCmd.AddCommand(mcpCmd)
}
