package main

import (
	"testing"
)

func TestCommandTreeIsWired(t *testing.T) {
	for _, path := range [][]string{
		{"start"}, {"stop"}, {"status"}, {"search"},
		{"agent", "token", "create"}, {"agent", "token", "list"}, {"agent", "token", "revoke"},
		{"tls", "fingerprint"}, {"mcp", "start"}, {"auth", "login"},
	} {
		cmd, rest, err := rootCmd.Find(path)
		if err != nil || len(rest) != 0 || cmd == rootCmd {
			t.Errorf("command %v is not registered (rest %v, err %v)", path, rest, err)
		}
	}
}

func TestStartDefaultsArePrivate(t *testing.T) {
	for flag, want := range map[string]string{"no-tls": "false", "telemetry": "false", "telemetry-debug": "false"} {
		f := startCmd.Flags().Lookup(flag)
		if f == nil {
			t.Errorf("start has no --%s flag", flag)
			continue
		}
		if f.DefValue != want {
			t.Errorf("--%s defaults to %s, want %s", flag, f.DefValue, want)
		}
	}
}
