package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
	"github.com/Ravn-d/ravnd-core/rules"
)

func seedAlertDB(t *testing.T, lines ...string) {
	t.Helper()
	seedDB(t, true, lines...)
}

func seedDB(t *testing.T, detectAtIngest bool, lines ...string) {
	t.Helper()
	previous := dbPath
	dbPath = filepath.Join(t.TempDir(), "alerts.db")
	t.Cleanup(func() {
		dbPath = previous
		outputFormat = "json"
		alertsStatus = detect.StatusOpen
		rulesRunSince = "24h"
		rulesDir = ""
		rootCmd.SetArgs(nil)
	})

	cfg := sqlite.DefaultConfig()
	cfg.Path = dbPath
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	builtin, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	records := make([]ingest.Record, 0, len(lines))
	for _, l := range lines {
		records = append(records, ingest.Record{Event: logparse.Parse(logparse.Input{
			Line: l, Collector: "syslog", AgentID: "web01", ReceivedAt: time.Now().UTC(), Location: time.UTC,
		})})
	}
	store := ingest.NewSQLiteStore(provider.GetDB())
	if detectAtIngest {
		store = store.WithDetector(detect.NewDetector(builtin))
	}
	if _, err := store.InsertBatch(t.Context(), records); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if err := provider.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
}

func runAlerts(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"alerts"}, args...))
	err := rootCmd.Execute()
	return out.String(), err
}

const (
	cliRefused = "Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	cliAllowed = "Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
)

func TestAlertsListShowAndAck(t *testing.T) {
	seedAlertDB(t, cliRefused, cliAllowed)

	list, err := runAlerts(t, "list", "-o", "table")
	if err != nil {
		t.Fatalf("alerts list: %v\n%s", err, list)
	}
	rows := strings.Split(strings.TrimSpace(list), "\n")
	if len(rows) != 2 || !strings.Contains(rows[1], "sudo-not-in-sudoers") || !strings.Contains(rows[1], "user=alice") {
		t.Fatalf("want a header and one alert for alice, got:\n%s", list)
	}
	id := strings.Fields(rows[1])[0]

	show, err := runAlerts(t, "show", id, "-o", "table")
	if err != nil {
		t.Fatalf("alerts show: %v", err)
	}
	if !strings.Contains(show, "NOT in sudoers") || !strings.Contains(show, "medium") {
		t.Fatalf("show must print the alert and the line that caused it:\n%s", show)
	}

	if out, err := runAlerts(t, "ack", id); err != nil {
		t.Fatalf("alerts ack: %v\n%s", err, out)
	}
	after, err := runAlerts(t, "list", "-o", "table")
	if err != nil || strings.TrimSpace(after) != "No alerts." {
		t.Fatalf("an acknowledged alert must leave the open list, got %q (%v)", after, err)
	}
	all, err := runAlerts(t, "list", "-o", "table", "--status", "all")
	if err != nil || !strings.Contains(all, "acknowledged") {
		t.Fatalf("--status all must still show it:\n%s (%v)", all, err)
	}
}

func TestAlertsListIsEmptyWithoutIncidents(t *testing.T) {
	seedAlertDB(t, cliAllowed)
	out, err := runAlerts(t, "list", "-o", "table")
	if err != nil || strings.TrimSpace(out) != "No alerts." {
		t.Fatalf("normal activity must list no alerts, got %q (%v)", out, err)
	}
}

func TestAlertsRejectUnknownStatusAndID(t *testing.T) {
	seedAlertDB(t, cliAllowed)
	if _, err := runAlerts(t, "list", "--status", "closed"); err == nil || !strings.Contains(err.Error(), "must be open, acknowledged or all") {
		t.Fatalf("want a status error, got %v", err)
	}
	if _, err := runAlerts(t, "show", "nope"); err == nil || !strings.Contains(err.Error(), "alert not found") {
		t.Fatalf("want a not found error, got %v", err)
	}
}

func TestRulesRunFindsIncidentsInStoredEventsOnce(t *testing.T) {
	seedDB(t, false, cliRefused, cliAllowed)
	if out, err := runAlerts(t, "list", "-o", "table"); err != nil || strings.TrimSpace(out) != "No alerts." {
		t.Fatalf("no rules ran at ingest, got %q (%v)", out, err)
	}

	first, err := runRules(t, "run", "--since", "30d")
	if err != nil || !strings.Contains(first, "Checked 2 events") || !strings.Contains(first, "New alerts: 1.") {
		t.Fatalf("want 2 events checked and 1 new alert, got %q (%v)", first, err)
	}
	second, err := runRules(t, "run", "--since", "30d")
	if err != nil || !strings.Contains(second, "New alerts: 0.") {
		t.Fatalf("a second run must find nothing new, got %q (%v)", second, err)
	}
	list, err := runAlerts(t, "list", "-o", "table")
	if err != nil || !strings.Contains(list, "sudo-not-in-sudoers") || !strings.Contains(list, " 1 ") {
		t.Fatalf("want the sudo alert with 1 event, got:\n%s (%v)", list, err)
	}
}
