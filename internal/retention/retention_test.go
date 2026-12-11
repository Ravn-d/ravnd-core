package retention_test

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/internal/retention"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
	"github.com/Ravn-d/ravnd-core/rules"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "retention.db")
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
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
	return provider.GetDB()
}

func newStore(t *testing.T) (*retention.Store, *sql.DB) {
	t.Helper()
	db := newDB(t)
	return retention.NewStore(db).WithClock(func() time.Time { return now }), db
}

func builtinRules(t *testing.T) []detect.Rule {
	t.Helper()
	loaded, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	return loaded
}

func store(t *testing.T, db *sql.DB, storedDaysAgo int, lines ...string) {
	t.Helper()
	records := make([]ingest.Record, 0, len(lines))
	for i, text := range lines {
		records = append(records, ingest.Record{
			Event: logparse.Parse(logparse.Input{Line: text, Collector: "syslog", AgentID: "web01", ReceivedAt: now, Location: time.UTC}),
			Key:   fmt.Sprintf("%d/%d/%s", storedDaysAgo, i, text),
		})
	}
	sink := ingest.NewSQLiteStore(db).WithDetector(detect.NewDetector(builtinRules(t)))
	if _, err := sink.InsertBatch(t.Context(), records); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	storedAt := now.AddDate(0, 0, -storedDaysAgo).Format("2006-01-02 15:04:05")
	if _, err := db.ExecContext(t.Context(),
		`UPDATE log_events SET created_at = ? WHERE ingest_key LIKE ?`, storedAt, fmt.Sprintf("%d/%%", storedDaysAgo)); err != nil {
		t.Fatalf("set the age of the test events: %v", err)
	}
}

func count(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

const (
	refusedAlice = "Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	loginBob     = "Dec  7 10:08:00 web01 sshd[100]: Accepted password for bob from 192.0.2.9 port 4000 ssh2"
)

func failedRoot(second int) string {
	return fmt.Sprintf("Dec  7 10:00:%02d web01 sshd[%d]: Failed password for root from 203.0.113.7 port %d ssh2", second, 200+second, 5000+second)
}

func TestPolicyIsReadFromWhatPeopleType(t *testing.T) {
	for text, days := range map[string]int{"90d": 90, "1d": 1, "12w": 84, "2y": 730, "forever": 0, " 30D ": 30} {
		policy, err := retention.ParsePolicy(text)
		if err != nil || policy.Days != days {
			t.Errorf("%q: want %d days, got %+v, %v", text, days, policy, err)
		}
	}
	for _, bad := range []string{"", "90", "0d", "-5d", "soon", "9999999d", "1.5d", "d"} {
		if _, err := retention.ParsePolicy(bad); !errors.Is(err, retention.ErrBadPolicy) {
			t.Errorf("%q: want ErrBadPolicy, got %v", bad, err)
		}
	}
	if (retention.Policy{Days: 90}).String() != "90 days" || (retention.Policy{Days: 1}).String() != "1 day" || (retention.Policy{}).String() != "forever" {
		t.Fatal("a policy must read as '90 days', '1 day' or 'forever'")
	}
}

func TestNothingIsDeletedUntilAPeriodIsSet(t *testing.T) {
	s, db := newStore(t)
	store(t, db, 400, loginBob)

	policy, err := s.Policy(t.Context())
	if err != nil || !policy.Forever() {
		t.Fatalf("a new database keeps logs forever, got %+v, %v", policy, err)
	}
	result, err := s.Prune(t.Context())
	if err != nil || result.Deleted != 0 || count(t, db, "log_events") != 1 {
		t.Fatalf("without a period nothing may be deleted, got %+v, %v", result, err)
	}
}

func TestSetPolicyIsKept(t *testing.T) {
	s, db := newStore(t)
	if err := s.SetPolicy(t.Context(), retention.Policy{Days: 30}); err != nil {
		t.Fatalf("set: %v", err)
	}
	again, err := retention.NewStore(db).Policy(t.Context())
	if err != nil || again.Days != 30 {
		t.Fatalf("want 30 days from a second store, got %+v, %v", again, err)
	}
	if err := s.SetPolicy(t.Context(), retention.Policy{}); err != nil {
		t.Fatalf("set forever: %v", err)
	}
	if policy, err := s.Policy(t.Context()); err != nil || !policy.Forever() {
		t.Fatalf("want forever, got %+v, %v", policy, err)
	}
	if err := s.SetPolicy(t.Context(), retention.Policy{Days: -1}); !errors.Is(err, retention.ErrBadPolicy) {
		t.Fatalf("a negative period must be refused, got %v", err)
	}
}

func TestPruneDeletesOnlyLogsOlderThanThePeriod(t *testing.T) {
	s, db := newStore(t)
	store(t, db, 100, loginBob)
	store(t, db, 31, "Dec  7 10:08:01 web01 sshd[101]: Accepted password for carol from 192.0.2.10 port 4001 ssh2")
	store(t, db, 29, "Dec  7 10:08:02 web01 sshd[102]: Accepted password for dave from 192.0.2.11 port 4002 ssh2")
	store(t, db, 0, "Dec  7 10:08:03 web01 sshd[103]: Accepted password for erin from 192.0.2.12 port 4003 ssh2")
	if err := s.SetPolicy(t.Context(), retention.Policy{Days: 30}); err != nil {
		t.Fatalf("set: %v", err)
	}

	result, err := s.Prune(t.Context())
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if result.Deleted != 2 || count(t, db, "log_events") != 2 {
		t.Fatalf("want the 100 and 31 day old logs deleted, got %+v with %d left", result, count(t, db, "log_events"))
	}
	if !result.Cutoff.Equal(now.AddDate(0, 0, -30)) {
		t.Fatalf("want the cutoff 30 days back, got %s", result.Cutoff)
	}
	again, err := s.Prune(t.Context())
	if err != nil || again.Deleted != 0 {
		t.Fatalf("a second run has nothing to delete, got %+v, %v", again, err)
	}
}

func TestPruneWorksThroughMoreLogsThanOneBatch(t *testing.T) {
	s, db := newStore(t)
	var lines []string
	for i := range 7 {
		lines = append(lines, fmt.Sprintf("Dec  7 10:09:%02d web01 sshd[%d]: Accepted password for bob from 192.0.2.9 port %d ssh2", i, 300+i, 4100+i))
	}
	store(t, db, 50, lines...)
	store(t, db, 0, loginBob)
	if err := s.SetPolicy(t.Context(), retention.Policy{Days: 30}); err != nil {
		t.Fatalf("set: %v", err)
	}
	result, err := s.WithBatchSize(3).Prune(t.Context())
	if err != nil || result.Deleted != 7 || count(t, db, "log_events") != 1 {
		t.Fatalf("want all 7 old logs deleted in batches of 3, got %+v, %v", result, err)
	}
}

func sameAlertWithoutLines(t *testing.T, alerts *detect.AlertStore, before, after detect.Alert) {
	t.Helper()
	if after.ID != before.ID || after.EventCount != before.EventCount {
		t.Errorf("alert changed: before %+v, after %+v", before, after)
	}
	evidence, err := alerts.Evidence(t.Context(), after, 10)
	if err != nil || len(evidence.Events) != 0 {
		t.Errorf("the log lines of %s are gone, got %+v, %v", after.ID, evidence.Events, err)
	}
}

func TestAlertOutlivesItsLogLines(t *testing.T) {
	s, db := newStore(t)
	var burst []string
	for i := range 6 {
		burst = append(burst, failedRoot(i))
	}
	store(t, db, 60, append(burst, refusedAlice)...)
	alerts := detect.NewAlertStore(db)
	before, err := alerts.List(t.Context(), detect.StatusAll, 10)
	if err != nil || len(before) != 2 {
		t.Fatalf("setup: want a brute force alert and a sudo alert, got %+v, %v", before, err)
	}
	if err := s.SetPolicy(t.Context(), retention.Policy{Days: 30}); err != nil {
		t.Fatalf("set: %v", err)
	}
	if _, err := s.Prune(t.Context()); err != nil {
		t.Fatalf("prune: %v", err)
	}

	after, err := alerts.List(t.Context(), detect.StatusAll, 10)
	if err != nil || len(after) != 2 {
		t.Fatalf("alerts must stay when their logs are deleted, got %+v, %v", after, err)
	}
	for i := range after {
		sameAlertWithoutLines(t, alerts, before[i], after[i])
	}
	for _, table := range []string{"log_events", "alert_events", "rule_hits"} {
		if left := count(t, db, table); left != 0 {
			t.Errorf("%s must hold nothing that points at deleted logs, has %d rows", table, left)
		}
	}
}

func TestUsageDescribesTheDatabase(t *testing.T) {
	s, db := newStore(t)
	store(t, db, 20, loginBob)
	store(t, db, 3, "Dec  7 10:08:01 web01 sshd[101]: Accepted password for carol from 192.0.2.10 port 4001 ssh2",
		"Dec  7 10:08:02 web01 sshd[102]: Accepted password for dave from 192.0.2.11 port 4002 ssh2")
	store(t, db, 0, "Dec  7 10:08:03 web01 sshd[103]: Accepted password for erin from 192.0.2.12 port 4003 ssh2")

	usage, err := s.Usage(t.Context())
	if err != nil {
		t.Fatalf("usage: %v", err)
	}
	if usage.Events != 4 || usage.DatabaseBytes <= 0 {
		t.Fatalf("want 4 events and a size, got %+v", usage)
	}
	if !usage.Oldest.Equal(now.AddDate(0, 0, -20)) {
		t.Fatalf("want the oldest log 20 days back, got %s", usage.Oldest)
	}
	if usage.EventsPerDay < 0.42 || usage.EventsPerDay > 0.44 {
		t.Fatalf("3 logs in the last 7 days are about 0.43 a day, got %f", usage.EventsPerDay)
	}
	if usage.BytesPerDay <= 0 || usage.BytesPerDay > usage.DatabaseBytes {
		t.Fatalf("want a growth estimate below the whole size, got %+v", usage)
	}
}

func TestUsageOfAnEmptyDatabase(t *testing.T) {
	s, _ := newStore(t)
	usage, err := s.Usage(t.Context())
	if err != nil || usage.Events != 0 || !usage.Oldest.IsZero() || usage.EventsPerDay != 0 || usage.BytesPerDay != 0 {
		t.Fatalf("an empty database has no logs, no oldest log and no growth, got %+v, %v", usage, err)
	}
}
