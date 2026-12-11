package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/retention"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const lowSpaceDays = 60

var retentionCmd = &cobra.Command{
	Use:   "retention",
	Short: "Choose how long ravnd keeps logs, and see how much space they use",
	Long: `ravnd keeps every log until you set a period. With a period, the running
server deletes logs that it stored longer ago than that, at start and then
every hour. The age of a log counts from the moment ravnd stored it, so a
host with a wrong clock cannot make its logs look old.

Alerts are kept. An alert whose log lines were deleted still shows what
happened, when and where, and says that its lines are no longer stored.`,
}

var retentionShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Show the period, the size of the database, its growth and the free disk space",
	Args:  cobra.NoArgs,
	RunE:  runRetentionShow,
}

var retentionSetCmd = &cobra.Command{
	Use:   "set <period>",
	Short: "Set how long logs are kept: for example 90d, 12w, 1y or forever",
	Example: `  sudo ravnd retention set 90d
  sudo ravnd retention set forever`,
	Args: cobra.ExactArgs(1),
	RunE: runRetentionSet,
}

var retentionRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Delete the logs that are older than the period now, without waiting for the server",
	Args:  cobra.NoArgs,
	RunE:  runRetentionRun,
}

func init() {
	retentionCmd.AddCommand(retentionShowCmd, retentionSetCmd, retentionRunCmd)
	rootCmd.AddCommand(retentionCmd)
}

func openRetentionStore(ctx context.Context) (*sqlite.SQLiteProvider, *retention.Store, error) {
	provider, err := openProvider(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	if err := provider.RunMigrations(ctx); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("migrate database: %w", err), provider.Close())
	}
	return provider, retention.NewStore(provider.GetDB()), nil
}

type retentionReport struct {
	KeepDays      int        `json:"keep_days"`
	Keep          string     `json:"keep"`
	Logs          int        `json:"logs"`
	Oldest        *time.Time `json:"oldest"`
	DatabaseBytes int64      `json:"database_bytes"`
	BytesPerDay   int64      `json:"bytes_per_day"`
	FreeBytes     *int64     `json:"free_bytes"`
	DaysUntilFull *int       `json:"days_until_full"`
}

func buildRetentionReport(ctx context.Context, store *retention.Store) (retentionReport, error) {
	policy, err := store.Policy(ctx)
	if err != nil {
		return retentionReport{}, err
	}
	usage, err := store.Usage(ctx)
	if err != nil {
		return retentionReport{}, err
	}
	report := retentionReport{
		KeepDays: policy.Days, Keep: policy.String(), Logs: usage.Events,
		DatabaseBytes: usage.DatabaseBytes, BytesPerDay: usage.BytesPerDay,
	}
	if !usage.Oldest.IsZero() {
		report.Oldest = &usage.Oldest
	}
	if free, known := diskFreeBytes(filepath.Dir(dbPath)); known {
		report.FreeBytes = &free
		if usage.BytesPerDay > 0 {
			days := int(free / usage.BytesPerDay)
			report.DaysUntilFull = &days
		}
	}
	return report, nil
}

func formatBytes(n int64) string {
	const unit = 1024
	switch {
	case n >= unit*unit*unit:
		return fmt.Sprintf("%.1f GB", float64(n)/(unit*unit*unit))
	case n >= unit*unit:
		return fmt.Sprintf("%.1f MB", float64(n)/(unit*unit))
	case n >= unit:
		return fmt.Sprintf("%.0f KB", float64(n)/unit)
	}
	return fmt.Sprintf("%d B", n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func printRetentionReport(w *textout.Writer, report retentionReport) {
	if report.KeepDays == 0 {
		w.Println("Logs are kept:    forever (nothing is deleted; set a period with: sudo ravnd retention set 90d)")
	} else {
		w.Printf("Logs are kept:    %s\n", report.Keep)
	}
	stored := plural(report.Logs, "log", "logs")
	if report.Oldest != nil {
		stored += ", the oldest stored on " + report.Oldest.Format("2006-01-02")
	}
	w.Printf("Stored:           %s\n", stored)
	size := formatBytes(report.DatabaseBytes)
	if report.BytesPerDay > 0 {
		size += ", growing about " + formatBytes(report.BytesPerDay) + " a day"
	}
	w.Printf("Database size:    %s\n", size)
	if report.FreeBytes == nil {
		return
	}
	w.Printf("Free disk space:  %s\n", formatBytes(*report.FreeBytes))
	if report.KeepDays == 0 && report.DaysUntilFull != nil && *report.DaysUntilFull < lowSpaceDays {
		w.Printf("\nWarning: at this rate the disk is full in about %s. Set a period, or free some space.\n",
			plural(*report.DaysUntilFull, "day", "days"))
	}
}

func runRetentionShow(cmd *cobra.Command, _ []string) (err error) {
	provider, store, err := openRetentionStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	report, err := buildRetentionReport(cmd.Context(), store)
	if err != nil {
		return err
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(), report, "json")
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	printRetentionReport(w, report)
	return nil
}

func runRetentionSet(cmd *cobra.Command, args []string) (err error) {
	policy, err := retention.ParsePolicy(args[0])
	if err != nil {
		return err
	}
	provider, store, err := openRetentionStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := store.SetPolicy(cmd.Context(), policy); err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	if policy.Forever() {
		w.Println("Logs are now kept forever. Nothing is deleted.")
		return nil
	}
	old, err := store.CountOlderThan(cmd.Context(), policy)
	if err != nil {
		return err
	}
	w.Printf("Logs are now kept for %s.\n", policy)
	if old == 0 {
		w.Println("No stored log is older than that, so nothing is deleted yet.")
		return nil
	}
	if old == 1 {
		w.Println("1 stored log is older than that.")
	} else {
		w.Printf("%d stored logs are older than that.\n", old)
	}
	w.Println("The running server deletes them within an hour. To delete them now: sudo ravnd retention run")
	return nil
}

func runRetentionRun(cmd *cobra.Command, _ []string) (err error) {
	provider, store, err := openRetentionStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	result, err := store.Prune(cmd.Context())
	if err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	switch {
	case result.Policy.Forever():
		w.Println("Logs are kept forever, so nothing was deleted. Set a period with: sudo ravnd retention set 90d")
	case result.Deleted == 0:
		w.Printf("Nothing to delete: no log is older than %s.\n", result.Policy)
	default:
		w.Printf("Deleted %s stored before %s.\n", plural(result.Deleted, "log", "logs"), result.Cutoff.Format("2006-01-02 15:04 UTC"))
	}
	return nil
}
