package agentconfig_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestLoadAppliesDefaults(t *testing.T) {
	cfg, err := agentconfig.Load(writeConfig(t, `{"server_url":"http://ravnd.example:8080","agent_id":"jetson01"}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.BatchSize != 500 || cfg.StateDir != "/var/lib/ravnd-agent" || cfg.Poll().Seconds() != 2 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestLoadRejectsBadServerURL(t *testing.T) {
	if _, err := agentconfig.Load(writeConfig(t, `{"server_url":"ravnd.example:8080"}`)); err == nil {
		t.Fatal("a server_url without http or https must be rejected")
	}
}

func TestLoadRejectsUnknownSourceKind(t *testing.T) {
	body := `{"server_url":"http://x:1","sources":[{"kind":"socket"}]}`
	if _, err := agentconfig.Load(writeConfig(t, body)); err == nil {
		t.Fatal("an unknown source kind must be rejected")
	}
}

func TestAuthLogIsPreferredOverJournald(t *testing.T) {
	dir := t.TempDir()
	authLog := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(authLog, nil, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := agentconfig.Load(writeConfig(t, `{"server_url":"http://x:1"}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	sources := cfg.WithAuthLogCandidates([]string{filepath.Join(dir, "missing"), authLog}).ResolvedSources()
	if len(sources) != 1 || sources[0].Kind != agentconfig.KindFile || sources[0].Path != authLog {
		t.Fatalf("sources %+v, want only the auth.log file", sources)
	}
}

func TestJournaldIsUsedWithoutAuthLog(t *testing.T) {
	cfg, err := agentconfig.Load(writeConfig(t, `{"server_url":"http://x:1","extra_sources":[{"kind":"file","path":"/var/log/nginx/access.log"}]}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	sources := cfg.WithAuthLogCandidates([]string{filepath.Join(t.TempDir(), "missing")}).ResolvedSources()
	if len(sources) != 2 || sources[0].Kind != agentconfig.KindJournald || sources[1].Path != "/var/log/nginx/access.log" {
		t.Fatalf("sources %+v, want journald plus the extra file", sources)
	}
}

func TestJournaldIsUsedWhenTheAuthLogCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	locked := filepath.Join(t.TempDir(), "secure")
	if err := os.WriteFile(locked, []byte("line\n"), 0o000); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := agentconfig.Load(writeConfig(t, `{"server_url":"http://x:1"}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	sources := cfg.WithAuthLogCandidates([]string{locked}).ResolvedSources()
	if len(sources) != 1 || sources[0].Kind != agentconfig.KindJournald {
		t.Fatalf("sources %+v, want journald because the log file is closed to this user", sources)
	}
}

const sampleFingerprint = "sha256:a61f6bc361b1379484ae2252aac314a34af040717d6f17f4301fad4452ea2d2c"

func TestFingerprintRequiresHTTPS(t *testing.T) {
	body := `{"server_url":"http://ravnd.example:8080","tls_fingerprint":"` + sampleFingerprint + `"}`
	if _, err := agentconfig.Load(writeConfig(t, body)); err == nil {
		t.Fatal("a pinned fingerprint with an http:// server_url must be rejected")
	}
}

func TestMalformedFingerprintIsRejected(t *testing.T) {
	body := `{"server_url":"https://ravnd.example:8080","tls_fingerprint":"sha256:1234"}`
	if _, err := agentconfig.Load(writeConfig(t, body)); err == nil {
		t.Fatal("a malformed fingerprint must be rejected")
	}
}

func TestHTTPSWithFingerprintLoads(t *testing.T) {
	body := `{"server_url":"https://ravnd.example:8080","tls_fingerprint":"` + sampleFingerprint + `"}`
	cfg, err := agentconfig.Load(writeConfig(t, body))
	if err != nil || cfg.TLSFingerprint != sampleFingerprint {
		t.Fatalf("load gave %+v, %v", cfg, err)
	}
}
