package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const notifyTestTimeout = 30 * time.Second

var (
	notifyURL         string
	notifyFormat      string
	notifyMinSeverity string
	notifyNoLogLines  bool
)

var notifyCmd = &cobra.Command{
	Use:   "notify",
	Short: "Choose where ravnd sends new alerts",
	Long: `A channel is one place that gets a message when a detection rule raises a
new alert. One incident is one message: later events of the same incident do
not send again.

Alerts that were raised before a channel was added, and alerts found by
'ravnd rules run', are not sent. The running server picks up a new channel
within a few seconds; it does not need a restart.`,
}

var notifyAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a place that gets new alerts",
}

var notifyAddWebhookCmd = &cobra.Command{
	Use:   "webhook",
	Short: "Send new alerts to a web address (ntfy, Slack, Discord, your own service)",
	Long: `ravnd sends an HTTP POST to the address for each new alert.

Formats:
  json   the alert as a JSON object, with a ready-made "text" field
  text   plain text with a Title header; this is what ntfy expects
  slack  {"text": "..."}; for Slack, and for Discord with /slack at the end
         of the webhook address

The address is often a secret. Leave out --url and the command asks for it,
so that it does not end up in the shell history or in the login log.`,
	Example: `  sudo ravnd notify add webhook --format text
  sudo ravnd notify add webhook --url https://ntfy.example.lan/alerts --format text
  sudo ravnd notify add webhook --format slack --min-severity high`,
	Args: cobra.NoArgs,
	RunE: runNotifyAddWebhook,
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
	flags := notifyAddWebhookCmd.Flags()
	flags.StringVar(&notifyURL, "url", "", "the web address; leave it out to be asked for it")
	flags.StringVar(&notifyFormat, "format", notify.FormatJSON, "json, text or slack")
	flags.StringVar(&notifyMinSeverity, "min-severity", "medium", "send alerts of this severity and higher: info, low, medium, high or critical")
	flags.BoolVar(&notifyNoLogLines, "no-log-lines", false, "do not put log lines into the messages")
	notifyAddCmd.AddCommand(notifyAddWebhookCmd)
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

func askForAddress(in io.Reader, w *textout.Writer) (string, error) {
	w.Printf("Address of the webhook: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	address := strings.TrimSpace(line)
	if address == "" {
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("read the address: %w", err)
		}
		return "", errors.New("no address was given: use --url, or type it when the command asks")
	}
	w.Println("")
	return address, nil
}

func runNotifyAddWebhook(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	address := notifyURL
	if address == "" {
		if address, err = askForAddress(cmd.InOrStdin(), w); err != nil {
			return err
		}
	}
	provider, store, err := openNotifyStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	channel, err := store.Add(cmd.Context(), notify.Channel{
		Kind:        notify.KindWebhook,
		MinSeverity: notifyMinSeverity,
		Webhook:     notify.WebhookSettings{URL: address, Format: notifyFormat, HideLogLines: notifyNoLogLines},
	})
	if err != nil {
		return err
	}
	w.Printf("Added channel %s: new alerts of severity %s and higher go to %s.\n", channel.ID, channel.MinSeverity, channel.Target())
	w.Printf("Check that it works: sudo ravnd notify test %s\n", channel.ID)
	return nil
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
		w.Println("No channels yet: alerts are not sent anywhere. Add one with: sudo ravnd notify add webhook")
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
