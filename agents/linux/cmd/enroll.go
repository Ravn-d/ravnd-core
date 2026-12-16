package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/enroll"
)

const (
	agentGroup = "ravnd-agent"
	checkEvery = time.Second
)

type options struct {
	configPath  string
	showVersion bool
	enroll      bool
	check       bool
	watches     bool
	noLoad      bool
	server      string
	join        string
	fingerprint string
	agentID     string
	wait        time.Duration
	above       int
}

func parseOptions(args []string) (options, error) {
	var o options
	flags := flag.NewFlagSet("ravnd-agent", flag.ContinueOnError)
	flags.StringVar(&o.configPath, "config", "/etc/ravnd/agent.json", "path to the agent configuration file")
	flags.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	flags.BoolVar(&o.enroll, "enroll", false, "get a token from the server with a join code, write the configuration file and exit")
	flags.StringVar(&o.server, "server", "", "with -enroll: the address of the ravnd server, for example https://logs.example.lan:8080")
	flags.StringVar(&o.join, "join", "", "with -enroll: the join code from 'ravnd agent enroll' on the server")
	flags.StringVar(&o.fingerprint, "fingerprint", "", "with -enroll: the TLS fingerprint of the server (sha256:...)")
	flags.StringVar(&o.agentID, "agent-id", "", "with -enroll: the name of this host on the server (default: the host name)")
	flags.BoolVar(&o.check, "check", false, "ask the server how many lines it has from this host and exit")
	flags.BoolVar(&o.watches, "watches", false, "as root: write the audit watches for password and key files, load them when they changed, and exit")
	flags.BoolVar(&o.noLoad, "no-load", false, "with -watches: write the rule file only, for use before auditd starts at boot")
	flags.DurationVar(&o.wait, "wait", 0, "with -check: wait this long for the first line, for example 30s")
	flags.IntVar(&o.above, "above", 0, "with -check -wait: wait until the server has more lines than this number")
	if err := flags.Parse(args); err != nil {
		return options{}, fmt.Errorf("read the command line: %w", err)
	}
	if flags.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return o, nil
}

func say(out io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(out, format, args...); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func configOwner() enroll.Owner {
	if os.Geteuid() != 0 {
		return enroll.Owner{}
	}
	group, err := user.LookupGroup(agentGroup)
	if err != nil {
		return enroll.Owner{}
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return enroll.Owner{}
	}
	return enroll.Owner{UID: 0, GID: gid, Group: true}
}

func runEnroll(ctx context.Context, o options, out io.Writer) error {
	agentID := o.agentID
	if agentID == "" {
		host, err := os.Hostname()
		if err != nil {
			return fmt.Errorf("find the host name (give a name with -agent-id): %w", err)
		}
		agentID = host
	}
	req := enroll.Request{ServerURL: o.server, JoinCode: o.join, Fingerprint: o.fingerprint, AgentID: agentID}
	token, err := enroll.Exchange(ctx, req)
	if err != nil {
		return err
	}
	if err := enroll.WriteConfig(o.configPath, req, token, configOwner()); err != nil {
		return fmt.Errorf("the server enrolled this host as %s, but the config was not written. Enroll again with a code from: sudo ravnd agent enroll --replace: %w", agentID, err)
	}
	return say(out, "Enrolled as %s at %s. The config is in %s.\n", agentID, o.server, o.configPath)
}

func runCheck(ctx context.Context, o options, out io.Writer) error {
	cfg, err := agentconfig.Load(o.configPath)
	if err != nil {
		return err
	}
	var status enroll.Status
	if o.wait > 0 {
		status, err = enroll.WaitForLines(ctx, cfg.ServerURL, cfg.Token, cfg.TLSFingerprint,
			enroll.Wait{Limit: o.wait, Every: checkEvery, Above: o.above})
	} else {
		status, err = enroll.Check(ctx, cfg.ServerURL, cfg.Token, cfg.TLSFingerprint)
	}
	if errors.Is(err, enroll.ErrNoLinesYet) {
		return fmt.Errorf("the server at %s accepts this host, but no new line arrived in %s. Is the agent running? (systemctl status ravnd-agent): %w",
			cfg.ServerURL, o.wait, err)
	}
	if err != nil {
		return err
	}
	if !status.Counted {
		return say(out, "The server at %s accepts this host. It is an older server that does not count lines for each host.\n", cfg.ServerURL)
	}
	lines := "lines"
	if status.Lines == 1 {
		lines = "line"
	}
	return say(out, "The server at %s accepts this host as %s and has %d %s from it.\n", cfg.ServerURL, status.AgentID, status.Lines, lines)
}
