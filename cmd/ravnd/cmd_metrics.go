package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/settings"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

const defaultMetricsListen = ":9469"

var metricsListen string

var metricsCmd = &cobra.Command{
	Use:   "metrics",
	Short: "Serve counters for Prometheus on their own port",
	Long: `ravnd can serve counters for Prometheus at /metrics, on a port of its own. It is
off by default. The counters hold no user names, host names or addresses: only
event classes, rule ids, severities, features and reasons for refused requests.

The metrics port has no token and no TLS, like most Prometheus targets. Open it
only to your Prometheus server, for example with a firewall rule, or listen on
one address only: ravnd metrics enable --listen 10.0.0.5:9469`,
}

var metricsEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Serve /metrics on a port of its own",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, _ []string) error { return setMetrics(cmd, metricsListen) },
}

var metricsDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Stop serving /metrics",
	Args:  cobra.NoArgs,
	RunE:  func(cmd *cobra.Command, _ []string) error { return setMetrics(cmd, "") },
}

var metricsStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show where /metrics is served, if anywhere",
	Args:  cobra.NoArgs,
	RunE:  runMetricsStatus,
}

func init() {
	metricsEnableCmd.Flags().StringVar(&metricsListen, "listen", defaultMetricsListen, "the address and port to listen on, for example :9469 or 10.0.0.5:9469")
	metricsCmd.AddCommand(metricsEnableCmd, metricsDisableCmd, metricsStatusCmd)
	rootCmd.AddCommand(metricsCmd)
}

func setMetrics(cmd *cobra.Command, listen string) (err error) {
	if listen != "" {
		if _, _, splitErr := net.SplitHostPort(listen); splitErr != nil {
			return fmt.Errorf("--listen %q must be an address and a port, for example :9469: %w", listen, splitErr)
		}
	}
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := provider.RunMigrations(cmd.Context()); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}
	if err := settings.NewStore(provider.GetDB()).Set(cmd.Context(), settingMetricsListen, listen); err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	report, err := askControl(cmd.Context(), http.MethodPost, controlReloadPath)
	switch {
	case errors.Is(err, errNoServer):
		w.Println("Saved. No running server was found; the change applies when the server starts.")
		return nil
	case err != nil:
		return err
	case report.Status.Error != "":
		return fmt.Errorf("saved, but the running server reports a problem:\n%s", report.Status.Error)
	case listen == "":
		w.Println("Saved. The running server no longer serves /metrics.")
	default:
		w.Printf("Saved. The running server serves /metrics on %s.\n", listen)
	}
	return nil
}

func readMetricsListen(cmd *cobra.Command) (listen string, err error) {
	if _, statErr := os.Stat(dbPath); statErr != nil {
		return "", nil
	}
	provider, err := openProvider(cmd.Context(), true)
	if err != nil {
		return "", err
	}
	defer closer.Join(&err, provider, "database")
	listen, _, err = settings.NewStore(provider.GetDB()).Get(cmd.Context(), settingMetricsListen)
	return listen, err
}

func runMetricsStatus(cmd *cobra.Command, _ []string) (err error) {
	listen, err := readMetricsListen(cmd)
	if err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	if listen == "" {
		w.Println("Metrics are off. Turn them on with: sudo ravnd metrics enable")
		return nil
	}
	w.Printf("Metrics are on: /metrics on %s\n", listen)
	return nil
}
