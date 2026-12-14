package main

import (
	"testing"
)

func TestCommandTreeIsWired(t *testing.T) {
	for _, path := range [][]string{
		{"init"}, {"start"}, {"status"}, {"search"},
		{"agent", "token", "create"}, {"agent", "token", "list"}, {"agent", "token", "revoke"},
		{"agent", "enroll"}, {"agent", "list"},
		{"tls", "fingerprint"}, {"mcp", "setup"}, {"mcp", "start"}, {"mcp", "status"},
		{"rules", "list"}, {"rules", "validate"}, {"rules", "test"}, {"rules", "run"}, {"rules", "reload"},
		{"alerts", "list"}, {"alerts", "show"}, {"alerts", "ack"},
		{"notify", "add", "webhook"}, {"notify", "add", "email"},
		{"retention", "show"}, {"retention", "set"}, {"retention", "run"},
		{"notify", "list"}, {"notify", "test"}, {"notify", "remove"},
	} {
		cmd, rest, err := rootCmd.Find(path)
		if err != nil || len(rest) != 0 || cmd == rootCmd {
			t.Errorf("command %v is not registered (rest %v, err %v)", path, rest, err)
		}
	}
}

func TestRemovedCommandsStayRemoved(t *testing.T) {
	for _, name := range []string{"auth", "stop", "scan"} {
		cmd, _, err := rootCmd.Find([]string{name})
		if err == nil && cmd != rootCmd {
			t.Errorf("command %q is registered; it has no working backend in core", name)
		}
	}
}

func TestStartServesTLSByDefault(t *testing.T) {
	f := startCmd.Flags().Lookup("no-tls")
	if f == nil {
		t.Fatal("start has no --no-tls flag")
	}
	if f.DefValue != "false" {
		t.Errorf("--no-tls defaults to %s, want false", f.DefValue)
	}
}

func TestStartHasNoOutboundFlags(t *testing.T) {
	for _, flag := range []string{"telemetry", "telemetry-debug", "syslog-port"} {
		if startCmd.Flags().Lookup(flag) != nil {
			t.Errorf("start still has --%s", flag)
		}
	}
	for _, flag := range []string{"config", "verbose"} {
		if rootCmd.PersistentFlags().Lookup(flag) != nil {
			t.Errorf("ravnd still has --%s, which nothing reads", flag)
		}
	}
}
