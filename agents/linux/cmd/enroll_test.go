package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const testToken = "rvd_test_token_that_must_stay_secret"

func enrollServer(t *testing.T, lines string) (*httptest.Server, string) {
	t.Helper()
	cert, fingerprint, err := tlscert.LoadOrCreate(t.TempDir(), []string{"localhost"})
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agents/enroll", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := io.WriteString(w, `{"agent_id":"web01","token":"`+testToken+`"}`); err != nil {
			t.Errorf("write: %v", err)
		}
	})
	mux.HandleFunc("GET /api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := io.WriteString(w, `{"status":"running","agent_id":"web01","agent_events":`+lines+`}`); err != nil {
			t.Errorf("write: %v", err)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = tlscert.ServerConfig(cert)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, fingerprint
}

func runCommand(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(t.Context(), log.New(io.Discard, "", 0), args, &out)
	return out.String(), err
}

func TestEnrollWritesTheConfigAndKeepsTheTokenQuiet(t *testing.T) {
	srv, fingerprint := enrollServer(t, "0")
	path := filepath.Join(t.TempDir(), "agent.json")

	out, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH",
		"-fingerprint", fingerprint, "-agent-id", "web01")
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if strings.Contains(out, testToken) || strings.Contains(out, "ABCD-EFGH") {
		t.Fatalf("the output must show neither the token nor the join code:\n%s", out)
	}
	if !strings.Contains(out, "web01") || !strings.Contains(out, path) {
		t.Fatalf("the output must name the host and the config file:\n%s", out)
	}
	cfg, err := agentconfig.Load(path)
	if err != nil || cfg.Token != testToken || cfg.AgentID != "web01" {
		t.Fatalf("the config must hold the enrollment, got %+v, %v", cfg, err)
	}
}

func TestEnrollUsesTheHostNameWhenNoNameIsGiven(t *testing.T) {
	srv, fingerprint := enrollServer(t, "0")
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH", "-fingerprint", fingerprint); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	cfg, err := agentconfig.Load(path)
	if err != nil || cfg.AgentID == "" {
		t.Fatalf("the host name must become the agent id, got %+v, %v", cfg, err)
	}
}

func TestEnrollFailureWritesNoConfig(t *testing.T) {
	srv, _ := enrollServer(t, "0")
	_, other, err := tlscert.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH", "-fingerprint", other); err == nil {
		t.Fatal("a wrong fingerprint must fail")
	}
	if _, err := agentconfig.Load(path); err == nil {
		t.Fatal("a failed enrollment must not leave a config")
	}
}

func TestCheckReportsLinesFromTheConfig(t *testing.T) {
	srv, fingerprint := enrollServer(t, "5")
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH",
		"-fingerprint", fingerprint, "-agent-id", "web01"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	out, err := runCommand(t, "-check", "-config", path)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(out, "5 lines") || !strings.Contains(out, "web01") || strings.Contains(out, testToken) {
		t.Fatalf("check must report the host and its 5 lines without the token:\n%s", out)
	}
}

func TestCheckWithWaitFailsWhenNoLineArrives(t *testing.T) {
	srv, fingerprint := enrollServer(t, "0")
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH",
		"-fingerprint", fingerprint, "-agent-id", "web01"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if out, err := runCommand(t, "-check", "-config", path); err != nil || !strings.Contains(out, "0 lines") {
		t.Fatalf("a plain check with no lines is not a failure, got %q, %v", out, err)
	}
	if _, err := runCommand(t, "-check", "-wait", "50ms", "-config", path); err == nil {
		t.Fatal("check -wait must fail when no line arrives in time")
	}
}

func TestUnknownFlagIsAnError(t *testing.T) {
	if _, err := runCommand(t, "-no-such-flag"); err == nil {
		t.Fatal("an unknown flag must be refused")
	}
}

func TestHelpIsNotAnError(t *testing.T) {
	if _, err := runCommand(t, "-h"); err != nil {
		t.Fatalf("asking for help must not fail: %v", err)
	}
}

func TestCheckWaitsForMoreLinesThanBefore(t *testing.T) {
	srv, fingerprint := enrollServer(t, "5")
	path := filepath.Join(t.TempDir(), "agent.json")
	if _, err := runCommand(t, "-enroll", "-config", path, "-server", srv.URL, "-join", "ABCD-EFGH",
		"-fingerprint", fingerprint, "-agent-id", "web01"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := runCommand(t, "-check", "-wait", "50ms", "-above", "4", "-config", path); err != nil {
		t.Fatalf("5 lines are more than 4: %v", err)
	}
	if _, err := runCommand(t, "-check", "-wait", "50ms", "-above", "5", "-config", path); err == nil {
		t.Fatal("5 lines are not more than 5, so the wait must fail")
	}
}
