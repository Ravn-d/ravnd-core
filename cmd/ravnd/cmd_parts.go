package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/settings"
)

const (
	settingPartsOff = "parts.off"
	partReceiver    = "receiver"
)

var serverParts = []string{partReceiver}

var partNeeds = map[string]string{
	partReceiver: "the HTTPS endpoints that agents enroll with and send logs to",
}

var partsCmd = &cobra.Command{
	Use:   "parts",
	Short: "Turn parts of the server on or off",
	Long: `Parts of the server that can be turned off. Every part is on by default.

receiver  The endpoints that agents enroll with and send logs to. When it is off,
          agents are refused with status 403 and keep their lines; they send them
          when the receiver is on again. /health stays on.`,
}

var partsListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show each server part and whether it is on",
	Args:  cobra.NoArgs,
	RunE:  runPartsList,
}

var partsEnableCmd = &cobra.Command{
	Use:   "enable PART",
	Short: "Turn a server part on",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setPart(cmd, args[0], true) },
}

var partsDisableCmd = &cobra.Command{
	Use:   "disable PART",
	Short: "Turn a server part off",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setPart(cmd, args[0], false) },
}

func init() {
	partsCmd.AddCommand(partsListCmd, partsEnableCmd, partsDisableCmd)
	rootCmd.AddCommand(partsCmd)
}

func readPartsOff(ctx context.Context, db *sql.DB) ([]string, error) {
	value, found, err := settings.NewStore(db).Get(ctx, settingPartsOff)
	if err != nil || !found {
		return nil, err
	}
	var off []string
	if err := json.Unmarshal([]byte(value), &off); err != nil {
		return nil, fmt.Errorf("read setting %s: %w", settingPartsOff, err)
	}
	return off, nil
}

func writePartsOff(ctx context.Context, db *sql.DB, off []string) error {
	sorted := append([]string{}, off...)
	slices.Sort(sorted)
	value, err := json.Marshal(slices.Compact(sorted))
	if err != nil {
		return fmt.Errorf("encode setting %s: %w", settingPartsOff, err)
	}
	return settings.NewStore(db).Set(ctx, settingPartsOff, string(value))
}

func knownPart(name string) error {
	if slices.Contains(serverParts, name) {
		return nil
	}
	return fmt.Errorf("no server part named %q; the parts are %v", name, serverParts)
}

func setPart(cmd *cobra.Command, name string, on bool) error {
	if err := knownPart(name); err != nil {
		return err
	}
	return changeChoices(cmd, func(c *choices) error {
		c.partsOff = toggle(c.partsOff, name, on)
		return nil
	})
}

func runPartsList(cmd *cobra.Command, _ []string) error {
	c, err := currentChoices(cmd.Context())
	if err != nil {
		return err
	}
	type row struct {
		Part string `json:"part"`
		On   bool   `json:"on"`
		What string `json:"what"`
	}
	rows := make([]row, 0, len(serverParts))
	for _, name := range serverParts {
		rows = append(rows, row{name, !slices.Contains(c.partsOff, name), partNeeds[name]})
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(), rows, "json")
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	lines := "PART\tSTATE\tWHAT\n"
	for _, r := range rows {
		lines += fmt.Sprintf("%s\t%s\t%s\n", r.Part, onOff(r.On), r.What)
	}
	if _, err := io.WriteString(tw, lines); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if _, err := io.WriteString(cmd.OutOrStdout(), b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func (a *App) whenReceiverOn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.receiverOff.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			if _, err := io.WriteString(w, `{"error":"the agent receiver is turned off on this server: ravnd parts enable receiver"}`); err != nil {
				a.logger.Printf("receiver: write refusal: %v", err)
			}
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *App) applyParts(ctx context.Context) error {
	off, err := readPartsOff(ctx, a.provider.GetDB())
	if err != nil {
		return err
	}
	offNow := slices.Contains(off, partReceiver)
	if a.receiverOff.Swap(offNow) != offNow {
		a.logger.Printf("parts: receiver is %s", onOff(!offNow))
	}
	return nil
}
