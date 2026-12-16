package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const (
	installScriptURL = "https://ravnd.ai/install.sh"
	listenPortFile   = "listen-port"
	serverHostFile   = "server-host"
	defaultPort      = 8080
)

var (
	enrollUses    int
	enrollExpires time.Duration
	enrollURL     string
	enrollReplace bool
)

var agentEnrollCmd = &cobra.Command{
	Use:   "enroll",
	Short: "Print one command that adds a host to this server",
	Long: `Make a join code and print the command to run on a host that will send
logs. The command installs the agent there and connects it to this server.

A join code works one time and for 15 minutes. It is not the agent token: the
agent gets its token from the server when it uses the code, so no secret that
stays valid appears in a command line or in the shell history.

A host name that is already enrolled is refused. Use --replace when you set
up a host again: the new agent takes over the name and the old token stops
working.`,
	Example: `  sudo ravnd agent enroll
  sudo ravnd agent enroll --uses 10 --expires 1h
  sudo ravnd agent enroll --url https://logs.example.lan:8080
  sudo ravnd agent enroll --replace`,
	Args: cobra.NoArgs,
	RunE: runAgentEnroll,
}

var agentListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the hosts that send logs, and when each one last reported",
	Args:  cobra.NoArgs,
	RunE:  runAgentList,
}

func init() {
	agentEnrollCmd.Flags().IntVar(&enrollUses, "uses", 1, "how many hosts can use the code")
	agentEnrollCmd.Flags().DurationVar(&enrollExpires, "expires", 15*time.Minute, "how long the code works, for example 15m or 1h")
	agentEnrollCmd.Flags().StringVar(&enrollURL, "url", "", "the address that hosts use to reach this server (default: https://<this host name>:<server port>)")
	agentEnrollCmd.Flags().BoolVar(&enrollReplace, "replace", false, "let the code take over a host name that is already enrolled; the old token of that host stops working")
	agentCmd.AddCommand(agentEnrollCmd, agentListCmd)
}

func writeListenPort(port int) error {
	path := filepath.Join(filepath.Dir(dbPath), listenPortFile)
	if err := os.WriteFile(path, []byte(strconv.Itoa(port)+"\n"), 0o644); err != nil {
		return fmt.Errorf("record the server port: %w", err)
	}
	return nil
}

func readListenPort() int {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), listenPortFile))
	if err != nil {
		return defaultPort
	}
	port, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || port < 1 || port > 65535 {
		return defaultPort
	}
	return port
}

func readServerHost() string {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(dbPath), serverHostFile))
	if err != nil {
		return ""
	}
	host := strings.TrimSpace(string(data))
	if host == "" || strings.ContainsAny(host, " \t/") {
		return ""
	}
	return host
}

func serverURL() (string, error) {
	if enrollURL != "" {
		if !strings.HasPrefix(enrollURL, "https://") {
			return "", fmt.Errorf("--url %q must start with https://", enrollURL)
		}
		return strings.TrimRight(enrollURL, "/"), nil
	}
	if host := readServerHost(); host != "" {
		return fmt.Sprintf("https://%s:%d", host, readListenPort()), nil
	}
	host, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("find this host name (give the address with --url): %w", err)
	}
	return fmt.Sprintf("https://%s:%d", host, readListenPort()), nil
}

func serverFingerprint() (string, error) {
	fingerprint, err := tlscert.ReadFingerprint(tlsDir())
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("this server has no TLS certificate yet; start it one time first (ravnd start): %w", err)
	}
	if err != nil {
		return "", fmt.Errorf("read the TLS fingerprint: %w", err)
	}
	return fingerprint, nil
}

func runAgentEnroll(cmd *cobra.Command, _ []string) (err error) {
	url, err := serverURL()
	if err != nil {
		return err
	}
	fingerprint, err := serverFingerprint()
	if err != nil {
		return err
	}
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := provider.RunMigrations(cmd.Context()); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	code, err := agentauth.NewStore(provider.GetDB()).CreateJoinCode(cmd.Context(),
		agentauth.JoinOptions{Uses: enrollUses, TTL: enrollExpires, Replace: enrollReplace})
	if err != nil {
		return fmt.Errorf("make a join code: %w", err)
	}
	sel, err := readSelection(cmd.Context(), provider.GetDB())
	if err != nil {
		return err
	}

	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	hosts := "1 host"
	if code.Uses > 1 {
		hosts = fmt.Sprintf("%d hosts", code.Uses)
	}
	w.Printf("Join code %s, for %s, works until %s.\n\n", code.Code, hosts, code.ExpiresAt.Local().Format("15:04"))
	if code.Replace {
		w.Println("This code replaces a host that is already enrolled under the same name; its old token stops working.")
		w.Println("")
	}
	w.Println("Run this on the host that will send logs:")
	w.Println("")
	w.Printf("  curl -fsSL %s | sudo sh -s agent --server %s --join %s --fingerprint %s%s\n\n",
		installScriptURL, url, code.Code, fingerprint, collectionFlags(sel))
	if flags := collectionFlags(sel); flags != "" {
		w.Printf("The line ends with%s because those features are on at this server. Remove a flag for a host\nthat should not collect it.\n\n", flags)
	}
	w.Printf("The host must be able to reach %s.\n", url)
	if enrollURL == "" {
		w.Println("If hosts use another name or port for this server, run the command again with --url.")
	}
	return nil
}

func runAgentList(cmd *cobra.Command, _ []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	agents, err := agentauth.NewStore(provider.GetDB()).Agents(cmd.Context())
	if err != nil {
		return err
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		if agents == nil {
			agents = []agentauth.Agent{}
		}
		return outputResults(cmd.OutOrStdout(), agents, "json")
	}
	if len(agents) == 0 {
		w := textout.New(cmd.OutOrStdout())
		w.Println("No hosts yet. Add one with: sudo ravnd agent enroll")
		return w.Close()
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "HOST\tSTATUS\tLAST SEEN\tEVENTS\tENROLLED"); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	for _, a := range agents {
		status := "active"
		if !a.Active {
			status = "revoked"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n",
			a.ID, status, timeOrDash(a.LastSeen), a.EventRows, a.Enrolled.UTC().Format(time.RFC3339)); err != nil {
			return fmt.Errorf("write table: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	return nil
}

func collectionFlags(sel detect.Selection) string {
	flags := ""
	for _, feature := range []string{"programs", "files"} {
		if !slices.Contains(sel.FeaturesOff, feature) {
			flags += " --" + feature
		}
	}
	return flags
}
