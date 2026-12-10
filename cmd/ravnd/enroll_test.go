package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

var joinInCommand = regexp.MustCompile(`--join ([A-Z2-9]{4}-[A-Z2-9]{4}) `)

func enrollSetup(t *testing.T, withCertificate bool) {
	t.Helper()
	previous := dbPath
	dbPath = filepath.Join(t.TempDir(), "ravnd.db")
	t.Cleanup(func() {
		dbPath = previous
		outputFormat = "json"
		enrollUses, enrollExpires, enrollURL, enrollReplace = 1, 15*time.Minute, "", false
		rootCmd.SetArgs(nil)
	})
	if withCertificate {
		if _, _, err := tlscert.LoadOrCreate(tlsDir(), []string{"localhost"}); err != nil {
			t.Fatalf("make certificate: %v", err)
		}
	}
}

func runAgent(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"agent"}, args...))
	err := rootCmd.Execute()
	return out.String(), err
}

func redeem(t *testing.T, code, agentID string) (string, error) {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = dbPath
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	}()
	return agentauth.NewStore(provider.GetDB()).Enroll(t.Context(), code, agentID)
}

func TestAgentEnrollPrintsOneWorkingCommand(t *testing.T) {
	enrollSetup(t, true)
	if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), listenPortFile), []byte("9443\n"), 0o600); err != nil {
		t.Fatalf("write port file: %v", err)
	}

	out, err := runAgent(t, "enroll")
	if err != nil {
		t.Fatalf("agent enroll: %v\n%s", err, out)
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatalf("hostname: %v", err)
	}
	for _, want := range []string{
		"curl -fsSL " + installScriptURL + " | sudo sh -s agent",
		"--server https://" + host + ":9443 ",
		"--fingerprint sha256:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the printed command lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "rvd_") {
		t.Errorf("the output must not contain an agent token:\n%s", out)
	}
	m := joinInCommand.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no join code in the printed command:\n%s", out)
	}
	if token, err := redeem(t, m[1], "web01"); err != nil || !strings.HasPrefix(token, "rvd_") {
		t.Fatalf("the printed code must enroll a host, got %q, %v", token, err)
	}
	if _, err := redeem(t, m[1], "web02"); err == nil {
		t.Fatal("the default code must work only once")
	}
}

func TestAgentEnrollOptions(t *testing.T) {
	enrollSetup(t, true)
	out, err := runAgent(t, "enroll", "--url", "https://logs.example.lan:8443/", "--uses", "3", "--expires", "1h")
	if err != nil {
		t.Fatalf("agent enroll: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--server https://logs.example.lan:8443 ") || !strings.Contains(out, "for 3 hosts") {
		t.Fatalf("--url and --uses must show in the output:\n%s", out)
	}
	if _, err := runAgent(t, "enroll", "--url", "logs.example.lan"); err == nil || !strings.Contains(err.Error(), "must start with https://") {
		t.Fatalf("an address without a scheme must be refused, got %v", err)
	}
	if _, err := runAgent(t, "enroll", "--url", "http://logs.example.lan:8080"); err == nil || !strings.Contains(err.Error(), "must start with https://") {
		t.Fatalf("an address without TLS must be refused, got %v", err)
	}
	if _, err := runAgent(t, "enroll", "--url", "", "--uses", "0"); err == nil {
		t.Fatal("0 uses must be refused")
	}
}

func TestAgentEnrollNeedsAStartedServer(t *testing.T) {
	enrollSetup(t, false)
	if _, err := runAgent(t, "enroll"); err == nil || !strings.Contains(err.Error(), "start it one time first") {
		t.Fatalf("without a certificate the command must say to start the server, got %v", err)
	}
}

func TestAgentListShowsEnrolledHosts(t *testing.T) {
	enrollSetup(t, true)
	out, err := runAgent(t, "enroll", "--uses", "2")
	if err != nil {
		t.Fatalf("agent enroll: %v", err)
	}
	empty, err := runAgent(t, "list", "-o", "table")
	if err != nil || !strings.Contains(empty, "No hosts yet") {
		t.Fatalf("want the no hosts message, got %q (%v)", empty, err)
	}
	code := joinInCommand.FindStringSubmatch(out)[1]
	for _, host := range []string{"web01", "db01"} {
		if _, err := redeem(t, code, host); err != nil {
			t.Fatalf("enroll %s: %v", host, err)
		}
	}
	list, err := runAgent(t, "list", "-o", "table")
	if err != nil {
		t.Fatalf("agent list: %v", err)
	}
	rows := strings.Split(strings.TrimSpace(list), "\n")
	if len(rows) != 3 || !strings.HasPrefix(rows[1], "web01") || !strings.HasPrefix(rows[2], "db01") || !strings.Contains(rows[1], "active") {
		t.Fatalf("want a header and two active hosts, got:\n%s", list)
	}
}

func TestAgentEnrollReplace(t *testing.T) {
	enrollSetup(t, true)
	first, err := runAgent(t, "enroll")
	if err != nil {
		t.Fatalf("agent enroll: %v", err)
	}
	if _, err := redeem(t, joinInCommand.FindStringSubmatch(first)[1], "web01"); err != nil {
		t.Fatalf("enroll web01: %v", err)
	}

	plain, err := runAgent(t, "enroll")
	if err != nil {
		t.Fatalf("agent enroll: %v", err)
	}
	if _, err := redeem(t, joinInCommand.FindStringSubmatch(plain)[1], "web01"); err == nil {
		t.Fatal("a code made without --replace must not take over web01")
	}

	out, err := runAgent(t, "enroll", "--replace")
	if err != nil {
		t.Fatalf("agent enroll --replace: %v", err)
	}
	if !strings.Contains(out, "replaces") {
		t.Errorf("the output must say that the code replaces an enrolled host:\n%s", out)
	}
	if _, err := redeem(t, joinInCommand.FindStringSubmatch(out)[1], "web01"); err != nil {
		t.Fatalf("a code made with --replace must take over web01: %v", err)
	}
}

func TestAgentEnrollUsesTheSavedServerAddress(t *testing.T) {
	enrollSetup(t, true)
	dir := filepath.Dir(dbPath)
	if err := os.WriteFile(filepath.Join(dir, listenPortFile), []byte("9443\n"), 0o600); err != nil {
		t.Fatalf("write port file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, serverHostFile), []byte("logs.example.lan\n"), 0o600); err != nil {
		t.Fatalf("write host file: %v", err)
	}
	out, err := runAgent(t, "enroll")
	if err != nil {
		t.Fatalf("agent enroll: %v\n%s", err, out)
	}
	if !strings.Contains(out, "--server https://logs.example.lan:9443 ") {
		t.Fatalf("the saved address must be used:\n%s", out)
	}

	for _, bad := range []string{"", "two words", "https://logs.example.lan", "logs.example.lan/path"} {
		if err := os.WriteFile(filepath.Join(dir, serverHostFile), []byte(bad+"\n"), 0o600); err != nil {
			t.Fatalf("write host file: %v", err)
		}
		host, err := os.Hostname()
		if err != nil {
			t.Fatalf("hostname: %v", err)
		}
		out, err := runAgent(t, "enroll")
		if err != nil || !strings.Contains(out, "--server https://"+host+":9443 ") {
			t.Fatalf("a saved address %q that is not a plain name must be ignored, got %v:\n%s", bad, err, out)
		}
	}
}
