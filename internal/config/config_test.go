package config_test

import (
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/config"
)

func TestShippedServerConfigLoads(t *testing.T) {
	t.Chdir("../..")

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("load configs/server.yaml: %v", err)
	}
	if cfg.Telemetry.Enabled {
		t.Error("the shipped config must keep telemetry off")
	}
	if !strings.Contains(cfg.Telemetry.Endpoint, "ravnd.ai") || !strings.Contains(cfg.Heartbeat.Endpoint, "ravnd.ai") {
		t.Errorf("service endpoints must be on ravnd.ai, got telemetry %q, heartbeat %q", cfg.Telemetry.Endpoint, cfg.Heartbeat.Endpoint)
	}
	if cfg.Environment.Mode == "" {
		t.Error("environment mode was not defaulted")
	}
}
