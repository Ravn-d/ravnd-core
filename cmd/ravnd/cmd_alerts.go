package main

import (
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

var (
	alertsStatus string
	alertsLimit  int
)

var alertsCmd = &cobra.Command{
	Use:   "alerts",
	Short: "Show what the detection rules found",
	Long: `An alert is one incident that a detection rule found. Repeated events of
the same kind from the same source in the same time window are one alert, and
its event count goes up.`,
}

var alertsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List alerts, most severe and most recent first",
	RunE:  runAlertsList,
}

var alertsShowCmd = &cobra.Command{
	Use:   "show <alert-id>",
	Short: "Show one alert and the log lines that caused it",
	Args:  cobra.ExactArgs(1),
	RunE:  runAlertsShow,
}

var alertsAckCmd = &cobra.Command{
	Use:   "ack <alert-id>",
	Short: "Mark an alert as acknowledged, so that it leaves the open list",
	Args:  cobra.ExactArgs(1),
	RunE:  runAlertsAck,
}

func init() {
	alertsListCmd.Flags().StringVar(&alertsStatus, "status", detect.StatusOpen, "open, acknowledged or all")
	alertsListCmd.Flags().IntVar(&alertsLimit, "limit", 50, "maximum number of alerts")
	alertsCmd.AddCommand(alertsListCmd, alertsShowCmd, alertsAckCmd)
	rootCmd.AddCommand(alertsCmd)
}

const alertTime = "2006-01-02 15:04:05Z"

func runAlertsList(cmd *cobra.Command, _ []string) (err error) {
	switch alertsStatus {
	case detect.StatusOpen, detect.StatusAcknowledged, detect.StatusAll:
	default:
		return fmt.Errorf("--status %q must be open, acknowledged or all", alertsStatus)
	}
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	alerts, err := detect.NewAlertStore(provider.GetDB()).List(cmd.Context(), alertsStatus, alertsLimit)
	if err != nil {
		return err
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		if alerts == nil {
			alerts = []detect.Alert{}
		}
		return outputResults(cmd.OutOrStdout(), alerts, "json")
	}
	if len(alerts) == 0 {
		w := textout.New(cmd.OutOrStdout())
		w.Println("No alerts.")
		return w.Close()
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tSEVERITY\tLAST SEEN\tEVENTS\tSTATUS\tRULE\tWHO / WHERE"); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	for _, a := range alerts {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			a.ID, a.Severity, a.LastSeen.UTC().Format(alertTime), a.EventCount, a.Status, a.RuleID, a.Group); err != nil {
			return fmt.Errorf("write table: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

func runAlertsShow(cmd *cobra.Command, args []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	store := detect.NewAlertStore(provider.GetDB())
	alert, err := store.Get(cmd.Context(), args[0])
	if err != nil {
		return err
	}
	events, err := store.Events(cmd.Context(), alert.ID)
	if err != nil {
		return err
	}
	expired := len(events) == 0 && alert.EventCount > 0
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(),
			map[string]interface{}{"alert": alert, "events": events, "events_expired": expired}, "json")
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("%s  %s\n", alert.ID, alert.Title)
	w.Printf("  Rule:       %s (version %d)\n", alert.RuleID, alert.RuleVersion)
	w.Printf("  Severity:   %s\n", alert.Severity)
	w.Printf("  Status:     %s\n", alert.Status)
	w.Printf("  Who/where:  %s\n", alert.Group)
	w.Printf("  First seen: %s\n", alert.FirstSeen.UTC().Format(alertTime))
	w.Printf("  Last seen:  %s\n", alert.LastSeen.UTC().Format(alertTime))
	w.Printf("  Events:     %d\n\n", alert.EventCount)
	for _, ev := range events {
		w.Printf("  %s  %s  %s\n", ev.Timestamp.UTC().Format(alertTime), ev.Host, ev.Message)
	}
	if expired {
		w.Println("  The log lines of this alert are no longer stored (see: ravnd retention show).")
	}
	return nil
}

func runAlertsAck(cmd *cobra.Command, args []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	if err := detect.NewAlertStore(provider.GetDB()).Acknowledge(cmd.Context(), args[0], time.Now()); err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("Alert %s acknowledged.\n", args[0])
	return nil
}
