package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

const rootLoginRule = `
id: ssh-root-password-login
version: 1
title: root logged in over SSH with a password
severity: high
kind: match
match:
  process: sshd
  message_contains: "Accepted password for root"
group_by: [host]
tests:
  fires:
    - name: root logs in with a password
      collector: syslog
      lines: ["Dec  7 11:00:00 web01 sshd[900]: Accepted password for root from 203.0.113.9 port 50000 ssh2"]
  silent:
    - name: an ordinary user logs in
      collector: syslog
      lines: ["Dec  7 11:01:00 web01 sshd[901]: Accepted password for alice from 192.0.2.7 port 50001 ssh2"]
`

const brokenRule = `
id: never-fires
version: 1
title: looks for a line that is not in its own example
severity: medium
kind: match
match:
  process: sshd
  message_contains: "this text is in no log line"
group_by: [host]
tests:
  fires:
    - name: does not match
      collector: syslog
      lines: ["Dec  7 11:00:00 web01 sshd[900]: Accepted password for root from 203.0.113.9 port 50000 ssh2"]
  silent:
    - name: quiet
      collector: syslog
      lines: ["Dec  7 11:01:00 web01 sshd[901]: Accepted password for alice from 192.0.2.7 port 50001 ssh2"]
`

func rootLogin(second int) string {
	return "Dec  7 11:00:0" + string(rune('0'+second)) + " web01 sshd[900]: Accepted password for root from 203.0.113.9 port 5000" +
		string(rune('0'+second)) + " ssh2"
}

type reloadBench struct {
	app      *App
	rulesDir string
	store    *ingest.SQLiteStore
	alerts   *detect.AlertStore
}

func newReloadBench(t *testing.T) *reloadBench {
	return newBench(t, true)
}

func newBench(t *testing.T, serve bool) *reloadBench {
	t.Helper()
	previous := dbPath
	dbPath = filepath.Join(t.TempDir(), "ravnd.db")
	t.Cleanup(func() {
		dbPath = previous
		rulesDir = ""
		outputFormat = "json"
		rootCmd.SetArgs(nil)
	})
	provider, err := openProvider(t.Context(), false)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	loaded, err := loadRules()
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	app := NewApp(provider, AppConfig{Logger: log.New(io.Discard, "", 0), Rules: loaded, LoadRules: rulesLoader()})
	if err := app.Start(t.Context()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Stop(t.Context()); err != nil {
			t.Errorf("stop: %v", err)
		}
	})
	if serve {
		stop, err := serveControl(app, nil)
		if err != nil {
			t.Fatalf("serve control: %v", err)
		}
		t.Cleanup(stop)
	}
	return &reloadBench{
		app:      app,
		rulesDir: filepath.Join(filepath.Dir(dbPath), defaultRulesFolder),
		store:    ingest.NewSQLiteStore(provider.GetDB()).WithDetector(app.detector),
		alerts:   detect.NewAlertStore(provider.GetDB()),
	}
}

func (b *reloadBench) addRule(t *testing.T, name, body string) {
	t.Helper()
	if err := os.MkdirAll(b.rulesDir, 0o750); err != nil {
		t.Fatalf("make rules folder: %v", err)
	}
	writeRule(t, b.rulesDir, name, body)
}

func (b *reloadBench) ingest(t *testing.T, line string) {
	t.Helper()
	record := ingest.Record{
		Event: logparse.Parse(logparse.Input{Line: line, Collector: "syslog", AgentID: "web01", ReceivedAt: time.Now().UTC(), Location: time.UTC}),
		Key:   line,
	}
	if _, err := b.store.InsertBatch(t.Context(), []ingest.Record{record}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func (b *reloadBench) alertsFor(t *testing.T, ruleID string) int {
	t.Helper()
	n, err := b.alerts.CountForRule(t.Context(), ruleID)
	if err != nil {
		t.Fatalf("count alerts: %v", err)
	}
	return n
}

func TestServerUsesANewRuleAfterAReloadWithoutARestart(t *testing.T) {
	b := newReloadBench(t)
	builtin := len(b.app.detector.Rules())

	b.ingest(t, rootLogin(1))
	if got := b.alertsFor(t, "ssh-root-password-login"); got != 0 {
		t.Fatalf("the rule does not exist yet, got %d alerts", got)
	}

	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	count, err := b.app.ReloadRules(t.Context())
	if err != nil || count != builtin+1 {
		t.Fatalf("want %d rules after the reload, got %d, %v", builtin+1, count, err)
	}
	b.ingest(t, rootLogin(2))
	if got := b.alertsFor(t, "ssh-root-password-login"); got != 1 {
		t.Fatalf("the new rule must raise an alert on a new event, got %d", got)
	}
}

func TestReloadKeepsTheOldRulesWhenOneRuleIsBroken(t *testing.T) {
	b := newReloadBench(t)
	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	if _, err := b.app.ReloadRules(t.Context()); err != nil {
		t.Fatalf("first reload: %v", err)
	}
	before := len(b.app.detector.Rules())

	for name, body := range map[string]string{
		"a rule that fails its own tests": brokenRule,
		"a file that is not a rule":       "id: [this is not\n",
	} {
		b.addRule(t, "never-fires.yaml", body)
		count, err := b.app.ReloadRules(t.Context())
		if err == nil {
			t.Fatalf("%s must make the reload fail", name)
		}
		if count != before || len(b.app.detector.Rules()) != before {
			t.Fatalf("%s: the server must keep its %d rules, has %d", name, before, len(b.app.detector.Rules()))
		}
	}
	if err := os.Remove(filepath.Join(b.rulesDir, "never-fires.yaml")); err != nil {
		t.Fatalf("remove rule: %v", err)
	}
	b.ingest(t, rootLogin(3))
	if got := b.alertsFor(t, "ssh-root-password-login"); got != 1 {
		t.Fatalf("the rules from before the failed reload must still work, got %d alerts", got)
	}
}

func TestRemovingARuleFileStopsTheRuleAfterAReload(t *testing.T) {
	b := newReloadBench(t)
	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	if _, err := b.app.ReloadRules(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if err := os.Remove(filepath.Join(b.rulesDir, "ssh-root-password-login.yaml")); err != nil {
		t.Fatalf("remove rule: %v", err)
	}
	if _, err := b.app.ReloadRules(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}
	b.ingest(t, rootLogin(4))
	if got := b.alertsFor(t, "ssh-root-password-login"); got != 0 {
		t.Fatalf("a removed rule must no longer raise alerts, got %d", got)
	}
}

func TestRulesCommandsReadTheFolderNextToTheDatabase(t *testing.T) {
	b := newReloadBench(t)
	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	out, err := runRules(t, "list", "-o", "table")
	if err != nil || !strings.Contains(out, "ssh-root-password-login") {
		t.Fatalf("rules list must show a rule from the folder next to the database, got %v:\n%s", err, out)
	}
}

func TestRulesReloadSaysWhenNoServerRuns(t *testing.T) {
	newBench(t, false)
	out, err := runRules(t, "reload")
	if err == nil || !strings.Contains(err.Error(), "no running ravnd server") {
		t.Fatalf("without a running server the command must say so, got %v:\n%s", err, out)
	}
}

func TestRulesReloadCommandTellsTheRunningServer(t *testing.T) {
	b := newReloadBench(t)
	builtin := len(b.app.detector.Rules())

	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	out, err := runRules(t, "reload")
	want := builtin + 1
	if err != nil || !strings.Contains(out, strconv.Itoa(want)+" rules") {
		t.Fatalf("want the server to report %d rules (it had %d), got %v:\n%s", want, builtin, err, out)
	}
	if got := len(b.app.detector.Rules()); got != builtin+1 {
		t.Fatalf("the running server must hold %d rules, has %d", builtin+1, got)
	}

	b.addRule(t, "never-fires.yaml", brokenRule)
	out, err = runRules(t, "reload")
	if err == nil || !strings.Contains(err.Error(), "never-fires") || !strings.Contains(err.Error(), "keeps") {
		t.Fatalf("a broken rule must be reported and the server must keep its rules, got %v:\n%s", err, out)
	}
	if got := len(b.app.detector.Rules()); got != builtin+1 {
		t.Fatalf("after a failed reload the server must still hold %d rules, has %d", builtin+1, got)
	}
}

func TestControlListsTheRulesInUseWithTheirSourceAndTheLastReload(t *testing.T) {
	b := newReloadBench(t)
	want := len(b.app.detector.Rules()) + 1
	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)
	if _, err := b.app.ReloadRules(t.Context()); err != nil {
		t.Fatalf("reload: %v", err)
	}

	report, err := askControl(t.Context(), http.MethodGet, controlRulesPath)
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	if len(report.Rules) != want || report.Status.Rules != want || report.Status.Error != "" || report.Status.At.IsZero() {
		t.Fatalf("want %d rules and a clean status with a time, got %d rules and %+v", want, len(report.Rules), report.Status)
	}
	var own, builtin ruleInfo
	for _, rule := range report.Rules {
		switch rule.ID {
		case "ssh-root-password-login":
			own = rule
		case "ssh-brute-force":
			builtin = rule
		}
	}
	wantPath := filepath.Join(b.rulesDir, "ssh-root-password-login.yaml")
	if own.Path != wantPath || own.BuiltIn || own.Severity != "high" || own.Kind != "match" || own.Version != 1 || own.Title == "" {
		t.Fatalf("the user's rule must carry its file path %s and its fields, got %+v", wantPath, own)
	}
	if !builtin.BuiltIn || builtin.Path != "" || builtin.Source != "built-in" {
		t.Fatalf("a built-in rule has no file path, got %+v", builtin)
	}

	b.addRule(t, "never-fires.yaml", brokenRule)
	failed, err := askControl(t.Context(), http.MethodPost, controlReloadPath)
	if err != nil {
		t.Fatalf("reload over the control socket: %v", err)
	}
	if failed.Status.Error == "" || !strings.Contains(failed.Status.Error, "never-fires") || len(failed.Rules) != want {
		t.Fatalf("a failed reload must report the problem and still list the %d rules in use, got %+v", want, failed.Status)
	}
	if _, err := askControl(t.Context(), http.MethodGet, "/nothing-here"); err == nil {
		t.Fatal("an unknown control request must be an error")
	}
}

func TestLeftoverControlSocketDoesNotStopANewServer(t *testing.T) {
	b := newBench(t, false)
	if err := os.WriteFile(filepath.Join(filepath.Dir(dbPath), controlSocket), []byte("left behind by a crash"), 0o600); err != nil {
		t.Fatalf("write leftover: %v", err)
	}
	if _, err := runRules(t, "reload"); err == nil || !strings.Contains(err.Error(), "no running ravnd server") {
		t.Fatalf("a leftover file is not a running server, got %v", err)
	}
	stop, err := serveControl(b.app, nil)
	if err != nil {
		t.Fatalf("a new server must replace a leftover socket file: %v", err)
	}
	t.Cleanup(stop)
	if out, err := runRules(t, "reload"); err != nil {
		t.Fatalf("reload after the restart: %v\n%s", err, out)
	}
}
