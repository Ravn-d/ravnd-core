package main

import (
	"context"
	"errors"
	"fmt"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const notifyTestTimeout = 30 * time.Second

var notifyCmd = &cobra.Command{
	Use:   "notify",
	Short: "Choose where ravnd sends new alerts",
	Long: `A channel is one place that gets a message when a detection rule raises a
new alert: a web address or a mail address. One incident is one message:
later events of the same incident do not send again.

Alerts that were raised before a channel was added, and alerts found by
'ravnd rules run', are not sent. The running server picks up a new channel
within a few seconds; it does not need a restart.`,
}

var notifyAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a place that gets new alerts",
}

var notifyListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the channels and how many alerts each one got",
	Args:  cobra.NoArgs,
	RunE:  runNotifyList,
}

var notifyTestCmd = &cobra.Command{
	Use:   "test <channel-id>",
	Short: "Send a test message to a channel now and show the result",
	Args:  cobra.ExactArgs(1),
	RunE:  runNotifyTest,
}

var notifyRemoveCmd = &cobra.Command{
	Use:   "remove <channel-id>",
	Short: "Remove a channel",
	Args:  cobra.ExactArgs(1),
	RunE:  runNotifyRemove,
}

func init() {
	notifyCmd.AddCommand(notifyAddCmd, notifyListCmd, notifyTestCmd, notifyRemoveCmd)
	rootCmd.AddCommand(notifyCmd)
}

func openNotifyStore(ctx context.Context) (*sqlite.SQLiteProvider, *notify.Store, error) {
	provider, err := openProvider(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	if err := provider.RunMigrations(ctx); err != nil {
		return nil, nil, errors.Join(fmt.Errorf("migrate database: %w", err), provider.Close())
	}
	return provider, notify.NewStore(provider.GetDB()), nil
}

type channelRow struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Target      string    `json:"target"`
	MinSeverity string    `json:"min_severity"`
	Sent        int       `json:"sent"`
	Waiting     int       `json:"waiting"`
	Failed      int       `json:"failed"`
	Added       time.Time `json:"added"`
}

func channelRows(ctx context.Context, store *notify.Store) ([]channelRow, error) {
	channels, err := store.Channels(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]channelRow, 0, len(channels))
	for _, channel := range channels {
		counts, err := store.Counts(ctx, channel.ID)
		if err != nil {
			return nil, err
		}
		rows = append(rows, channelRow{
			ID: channel.ID, Kind: string(channel.Kind), Target: channel.Target(), MinSeverity: channel.MinSeverity,
			Sent: counts.Sent, Waiting: counts.Waiting, Failed: counts.Failed, Added: channel.CreatedAt.UTC(),
		})
	}
	return rows, nil
}

func runNotifyList(cmd *cobra.Command, _ []string) (err error) {
	provider, store, err := openNotifyStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	rows, err := channelRows(cmd.Context(), store)
	if err != nil {
		return err
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(), rows, "json")
	}
	if len(rows) == 0 {
		w := textout.New(cmd.OutOrStdout())
		w.Println("No channels yet: alerts are not sent anywhere. Add one with: sudo ravnd notify add webhook (or: add email)")
		return w.Close()
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tKIND\tWHERE\tMIN SEVERITY\tSENT\tWAITING\tFAILED\tADDED"); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	for _, row := range rows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n", row.ID, row.Kind, row.Target, row.MinSeverity,
			row.Sent, row.Waiting, row.Failed, row.Added.Format(time.RFC3339)); err != nil {
			return fmt.Errorf("write table: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

func runNotifyTest(cmd *cobra.Command, args []string) (err error) {
	provider, store, err := openNotifyStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	channel, err := store.Channel(cmd.Context(), args[0])
	if err != nil {
		return err
	}
	sender, err := notify.SenderFor(channel)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(cmd.Context(), notifyTestTimeout)
	defer cancel()
	if err := sender.Send(ctx, notify.TestMessage(time.Now())); err != nil {
		return fmt.Errorf("the test message was not delivered: %w", err)
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("A test message was delivered to %s.\n", channel.Target())
	return nil
}

func runNotifyRemove(cmd *cobra.Command, args []string) (err error) {
	provider, store, err := openNotifyStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := store.Remove(cmd.Context(), args[0]); err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("Removed channel %s.\n", args[0])
	return nil
}
