package main

import (
	"database/sql"
	"io"
	"log"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/retention"
	"github.com/Ravn-d/ravnd-core/rules"
)

func runRetention(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"retention"}, args...))
	err := rootCmd.Execute()
	return out.String(), err
}

func withDB(t *testing.T, do func(db *sql.DB)) {
	t.Helper()
	provider, err := openProvider(t.Context(), false)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	do(provider.GetDB())
	if err := provider.Close(); err != nil {
		t.Fatalf("close database: %v", err)
	}
}

func ageAllLogs(t *testing.T, days int) {
	t.Helper()
	withDB(t, func(db *sql.DB) {
		storedAt := time.Now().UTC().AddDate(0, 0, -days).Format("2006-01-02 15:04:05")
		if _, err := db.ExecContext(t.Context(), `UPDATE log_events SET created_at = ?`, storedAt); err != nil {
			t.Fatalf("set the age of the logs: %v", err)
		}
	})
}

func logCount(t *testing.T) int {
	t.Helper()
	var n int
	withDB(t, func(db *sql.DB) {
		if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM log_events`).Scan(&n); err != nil {
			t.Fatalf("count logs: %v", err)
		}
	})
	return n
}

func TestRetentionShowSetAndRun(t *testing.T) {
	seedAlertDB(t, cliRefused, cliAllowed)

	show, err := runRetention(t, "show", "-o", "table")
	if err != nil || !strings.Contains(show, "forever") || !strings.Contains(show, "2 logs") {
		t.Fatalf("a new database keeps its 2 logs forever, got %v:\n%s", err, show)
	}

	ageAllLogs(t, 40)
	set, err := runRetention(t, "set", "30d")
	if err != nil || !strings.Contains(set, "30 days") || !strings.Contains(set, "2 stored logs are older") {
		t.Fatalf("set must confirm the period and say how many logs are now too old, got %v:\n%s", err, set)
	}
	if logCount(t) != 2 {
		t.Fatal("setting a period must not delete anything by itself")
	}
	if show, err := runRetention(t, "show", "-o", "json"); err != nil || !strings.Contains(show, `"keep_days": 30`) {
		t.Fatalf("show must report the new period, got %v:\n%s", err, show)
	}

	run, err := runRetention(t, "run")
	if err != nil || !strings.Contains(run, "2 logs") || logCount(t) != 0 {
		t.Fatalf("run must delete the 2 old logs, got %v with %d left:\n%s", err, logCount(t), run)
	}
	again, err := runRetention(t, "run")
	if err != nil || !strings.Contains(again, "Nothing") {
		t.Fatalf("a second run has nothing to do, got %v:\n%s", err, again)
	}
}

func TestRetentionSetRefusesWhatItCannotRead(t *testing.T) {
	seedAlertDB(t, cliAllowed)
	for _, bad := range []string{"soon", "90", "0d"} {
		if out, err := runRetention(t, "set", bad); err == nil {
			t.Errorf("%q must be refused:\n%s", bad, out)
		}
	}
	if out, err := runRetention(t, "set", "forever"); err != nil || !strings.Contains(out, "forever") {
		t.Fatalf("forever must be accepted, got %v:\n%s", err, out)
	}
	if out, err := runRetention(t, "run"); err != nil || !strings.Contains(out, "forever") {
		t.Fatalf("run without a period must say that logs are kept forever, got %v:\n%s", err, out)
	}
}

func TestAlertSaysWhenItsLogLinesAreGone(t *testing.T) {
	seedAlertDB(t, cliRefused)
	list, err := runAlerts(t, "list", "-o", "table")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	id := regexp.MustCompile(`\b[0-9a-f]{12}\b`).FindString(list)

	ageAllLogs(t, 40)
	if _, err := runRetention(t, "set", "30d"); err != nil {
		t.Fatalf("set: %v", err)
	}
	if _, err := runRetention(t, "run"); err != nil {
		t.Fatalf("run: %v", err)
	}

	show, err := runAlerts(t, "show", id, "-o", "table")
	if err != nil || !strings.Contains(show, "sudo refused") || !strings.Contains(show, "no longer stored") {
		t.Fatalf("the alert must stay and say that its log lines are gone, got %v:\n%s", err, show)
	}
	asJSON, err := runAlerts(t, "show", id, "-o", "json")
	if err != nil || !strings.Contains(asJSON, `"events_expired": true`) {
		t.Fatalf("the JSON form must say it too, got %v:\n%s", err, asJSON)
	}
}

func TestRunningServerDeletesOldLogs(t *testing.T) {
	seedAlertDB(t, cliRefused, cliAllowed)
	ageAllLogs(t, 40)
	provider, err := openProvider(t.Context(), false)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	keeper := retention.NewStore(provider.GetDB())
	builtin, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	app := NewApp(provider, AppConfig{Logger: log.New(io.Discard, "", 0), Rules: builtin, RetentionEvery: 20 * time.Millisecond})
	if err := app.Start(t.Context()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Stop(t.Context()); err != nil {
			t.Errorf("stop: %v", err)
		}
	})

	time.Sleep(100 * time.Millisecond)
	if usage, err := keeper.Usage(t.Context()); err != nil || usage.Events != 2 {
		t.Fatalf("without a period the server must delete nothing, got %+v, %v", usage, err)
	}
	if err := keeper.SetPolicy(t.Context(), retention.Policy{Days: 30}); err != nil {
		t.Fatalf("set: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if usage, err := keeper.Usage(t.Context()); err == nil && usage.Events == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the running server must delete the old logs after a period is set")
}
