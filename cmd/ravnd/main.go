package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

var (
	dbPath       string
	outputFormat string

	version   = "dev"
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

ravnd makes no outside connections.`,
	Version: fmt.Sprintf("%s (commit: %s, built: %s)", version, commit, buildDate),
}

func openProvider(ctx context.Context, readOnly bool) (*sqlite.SQLiteProvider, error) {
	if err := checkDatabaseFolder(dbPath); err != nil {
		return nil, err
	}
	cfg := sqlite.DefaultConfig()
	cfg.Path = dbPath
	cfg.ReadOnly = readOnly
	provider, err := sqlite.NewSQLiteProvider(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database %s: %w", dbPath, err)
	}
	return provider, nil
}

func chosenFormat(out io.Writer) string {
	if outputFormat != "auto" {
		return outputFormat
	}
	file, ok := out.(*os.File)
	if !ok {
		return "json"
	}
	info, err := file.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return "json"
	}
	return "table"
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
	case *QueryResult:
		return outputQueryTable(out, v)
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

var queryTableColumns = []struct{ title, field string }{
	{"TIME", "timestamp"},
	{"HOST", "host"},
	{"SEVERITY", "severity"},
	{"USER", "username"},
	{"IP", "source_ip"},
	{"MESSAGE", "message"},
}

func outputQueryTable(out io.Writer, result *QueryResult) error {
	if len(result.Rows) == 0 {
		if _, err := fmt.Fprintln(out, "No matching events."); err != nil {
			return fmt.Errorf("write table: %w", err)
		}
		return nil
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	titles := make([]string, len(queryTableColumns))
	for i, column := range queryTableColumns {
		titles[i] = column.title
	}
	lines := []string{strings.Join(titles, "\t")}
	for _, row := range result.Rows {
		cells := make([]string, len(queryTableColumns))
		for i, column := range queryTableColumns {
			cells[i] = tableCell(row[column.field])
		}
		lines = append(lines, strings.Join(cells, "\t"))
	}
	if _, err := fmt.Fprintln(tw, strings.Join(lines, "\n")); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

func tableCell(value interface{}) string {
	switch v := value.(type) {
	case nil:
		return "-"
	case time.Time:
		return v.UTC().Format("2006-01-02 15:04:05Z")
	case string:
		if v == "" {
			return "-"
		}
		return strings.NewReplacer("\t", " ", "\n", " ").Replace(v)
	default:
		return fmt.Sprint(v)
	}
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
	rootCmd.PersistentFlags().StringVar(&dbPath, "db-path", defaultDBPath, "path to the SQLite database (default: /var/lib/ravnd/ravnd.db on an installed server, else ./data/ravnd.db)")
	rootCmd.PersistentPreRunE = prepareDatabaseAccess
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "auto", "output format: table or json (default: table on a terminal, json when another program reads the output)")

	rootCmd.AddCommand(initCmd)

	startCmd.Flags().IntVar(&startPort, "port", 8080, "API server port")
	startCmd.Flags().BoolVar(&startNoTLS, "no-tls", false, "serve plain HTTP (local debugging only)")
	startCmd.Flags().StringVar(&startTLSDir, "tls-dir", "", "directory for the TLS certificate (default: tls next to the database)")
	startCmd.Flags().StringVar(&rulesDir, "rules-dir", "", "directory with your own detection rule files")
	rootCmd.AddCommand(startCmd)

	rootCmd.AddCommand(statusCmd)

	searchCmd.Flags().IntVar(&searchLimit, "limit", 100, "maximum number of results")
	searchCmd.Flags().StringVar(&searchTimeRange, "range", "24h", "time range (e.g., 1h, 24h, 7d)")
	rootCmd.AddCommand(searchCmd)

	mcpStartCmd.Flags().StringVar(&mcpTransport, "transport", "stdio", "transport type (stdio|http)")
	mcpStartCmd.Flags().BoolVar(&mcpReadOnly, "read-only", true, "read-only mode (no remediation)")
	mcpCmd.AddCommand(mcpSetupCmd)
	mcpCmd.AddCommand(mcpStartCmd)
	mcpCmd.AddCommand(mcpStatusCmd)
	rootCmd.AddCommand(mcpCmd)
}
