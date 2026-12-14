package agentconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const (
	KindFile     = "file"
	KindJournald = "journald"
	KindAudit    = "auditd"

	DefaultAuditLog = "/var/log/audit/audit.log"
	ProgramsMark    = "/etc/ravnd/record-programs"
)

type Source struct {
	Kind      string `json:"kind"`
	Path      string `json:"path"`
	Collector string `json:"collector"`
	FromStart bool   `json:"from_start"`
}

type Config struct {
	ServerURL      string   `json:"server_url"`
	AgentID        string   `json:"agent_id"`
	Token          string   `json:"token"`
	TLSFingerprint string   `json:"tls_fingerprint"`
	StateDir       string   `json:"state_dir"`
	BatchSize      int      `json:"batch_size"`
	PollSeconds    int      `json:"poll_seconds"`
	Sources        []Source `json:"sources"`
	ExtraSources   []Source `json:"extra_sources"`
	authLogPaths   []string
}

var authLogCandidates = []string{"/var/log/auth.log", "/var/log/secure"}

func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode config %s: %w", path, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.AgentID == "" {
		if host, err := os.Hostname(); err == nil {
			c.AgentID = host
		}
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/ravnd-agent"
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 500
	}
	if c.PollSeconds <= 0 {
		c.PollSeconds = 2
	}
}

func (c Config) Validate() error {
	u, err := url.Parse(c.ServerURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("server_url %q must be an http or https URL", c.ServerURL)
	}
	if c.AgentID == "" {
		return errors.New("agent_id is empty and the host name is unknown")
	}
	if err := c.validateTLS(u.Scheme); err != nil {
		return err
	}
	for _, s := range append(append([]Source{}, c.Sources...), c.ExtraSources...) {
		if s.Kind != KindFile && s.Kind != KindJournald && s.Kind != KindAudit {
			return fmt.Errorf("source kind %q must be %q or %q", s.Kind, KindFile, KindJournald)
		}
		if s.Kind == KindFile && s.Path == "" {
			return errors.New("a file source needs a path")
		}
	}
	return nil
}

func (c Config) Poll() time.Duration {
	return time.Duration(c.PollSeconds) * time.Second
}

func (c Config) ResolvedSources() []Source {
	sources := c.Sources
	if len(sources) == 0 {
		sources = []Source{c.authSource()}
		if c.recordsPrograms() {
			sources = append(sources, Source{Kind: KindAudit})
		}
	}
	return append(append([]Source{}, sources...), c.ExtraSources...)
}

func (c Config) recordsPrograms() bool {
	for _, s := range c.ExtraSources {
		if s.Kind == KindAudit {
			return false
		}
	}
	if _, err := os.Stat(ProgramsMark); err != nil {
		return false
	}
	return readable(DefaultAuditLog)
}

func (c Config) authSource() Source {
	candidates := c.authLogPaths
	if candidates == nil {
		candidates = authLogCandidates
	}
	for _, path := range candidates {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && readable(path) {
			return Source{Kind: KindFile, Path: path, Collector: "syslog"}
		}
	}
	return Source{Kind: KindJournald, Collector: "journald"}
}

func readable(path string) bool {
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	return file.Close() == nil
}

func (c Config) WithAuthLogCandidates(paths []string) Config {
	c.authLogPaths = paths
	return c
}

func (c Config) validateTLS(scheme string) error {
	if c.TLSFingerprint == "" {
		return nil
	}
	if scheme != "https" {
		return errors.New("tls_fingerprint is set, so server_url must start with https://")
	}
	if _, err := tlscert.NormalizeFingerprint(c.TLSFingerprint); err != nil {
		return fmt.Errorf("tls_fingerprint: %w", err)
	}
	return nil
}
