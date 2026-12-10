package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/runner"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/ship"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const version = "0.2.0"

func main() {
	logger := log.New(os.Stderr, "ravnd-agent: ", log.LstdFlags)
	if err := run(logger); err != nil {
		logger.Printf("%v", err)
		os.Exit(1)
	}
}

func run(logger *log.Logger) (err error) {
	configPath := flag.String("config", "/etc/ravnd/agent.json", "path to the agent configuration file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		if _, err := fmt.Fprintln(os.Stdout, "ravnd-agent", version); err != nil {
			return fmt.Errorf("print version: %w", err)
		}
		return nil
	}

	cfg, err := agentconfig.Load(*configPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	sources, err := openSources(ctx, cfg)
	defer func() { err = errors.Join(err, closeSources(sources)) }()
	if err != nil {
		return err
	}

	timezone := ship.LocalTimezone()
	httpClient, err := newHTTPClient(cfg.TLSFingerprint)
	if err != nil {
		return err
	}
	client := ship.NewClient(cfg.ServerURL, cfg.Token, cfg.AgentID, timezone, httpClient)
	logger.Printf("version %s, agent %s, server %s, time zone %s, %d source(s)", version, cfg.AgentID, cfg.ServerURL, timezone, len(sources))
	for _, src := range sources {
		logger.Printf("source %s", src.Name())
	}
	return runner.New(sources, client, cfg.BatchSize, cfg.Poll(), logger).Run(ctx)
}

func openSources(ctx context.Context, cfg agentconfig.Config) ([]source.Source, error) {
	var sources []source.Source
	for _, s := range cfg.ResolvedSources() {
		src, err := openSource(ctx, cfg.StateDir, s)
		if err != nil {
			return sources, err
		}
		sources = append(sources, src)
	}
	return sources, nil
}

func openSource(ctx context.Context, stateDir string, s agentconfig.Source) (source.Source, error) {
	if s.Kind == agentconfig.KindJournald {
		return source.NewJournal(ctx, stateDir, source.AuthMatches, source.ExecJournalctl)
	}
	collector := s.Collector
	if collector == "" {
		collector = "file_monitor"
	}
	return source.NewFile(s.Path, collector, stateDir, s.FromStart)
}

func closeSources(sources []source.Source) error {
	var errs []error
	for _, src := range sources {
		if err := src.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close %s: %w", src.Name(), err))
		}
	}
	return errors.Join(errs...)
}

func newHTTPClient(fingerprint string) (*http.Client, error) {
	if fingerprint == "" {
		return &http.Client{Timeout: 30 * time.Second}, nil
	}
	tlsConfig, err := tlscert.PinnedClientConfig(fingerprint)
	if err != nil {
		return nil, fmt.Errorf("tls_fingerprint: %w", err)
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConfig}}, nil
}
