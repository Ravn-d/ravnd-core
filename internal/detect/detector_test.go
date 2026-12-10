package detect_test

import (
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const (
	refusedAlice  = "Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	refusedAlice2 = "Dec  7 10:07:41 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
	refusedBob    = "Dec  7 10:08:02 web01 sudo:      bob : user NOT in sudoers ; TTY=pts/2 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash"
	refusedLater  = "Dec  7 13:30:00 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	allowedDeploy = "Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
)

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "detect.db")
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

func ruleFrom(t *testing.T, body string) detect.Rule {
	t.Helper()
	rules, err := detect.Load(fstest.MapFS{"rule.yaml": &fstest.MapFile{Data: []byte(body)}}, "test")
	if err != nil {
		t.Fatalf("load rule: %v", err)
	}
	return rules[0]
}

type line struct {
	text, position string
}

func send(t *testing.T, db *sql.DB, rules []detect.Rule, lines ...line) error {
	t.Helper()
	received := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	records := make([]ingest.Record, 0, len(lines))
	for _, l := range lines {
		records = append(records, ingest.Record{
			Event: logparse.Parse(logparse.Input{Line: l.text, Collector: "syslog", AgentID: "web01", ReceivedAt: received, Location: time.UTC}),
			Key:   l.position,
		})
	}
	_, err := ingest.NewSQLiteStore(db).WithDetector(detect.NewDetector(rules)).InsertBatch(t.Context(), records)
	return err
}

func mustSend(t *testing.T, db *sql.DB, rules []detect.Rule, lines ...line) {
	t.Helper()
	if err := send(t, db, rules, lines...); err != nil {
		t.Fatalf("ingest: %v", err)
	}
}

func openAlerts(t *testing.T, db *sql.DB) []detect.Alert {
	t.Helper()
	alerts, err := detect.NewAlertStore(db).List(t.Context(), detect.StatusAll, 100)
	if err != nil {
		t.Fatalf("list alerts: %v", err)
	}
	return alerts
}

func TestMatchRuleCreatesAnAlertWithEvidence(t *testing.T) {
	db := newDB(t)
	rule := ruleFrom(t, validMatch)
	mustSend(t, db, []detect.Rule{rule}, line{text: refusedAlice}, line{text: allowedDeploy})

	alerts := openAlerts(t, db)
	if len(alerts) != 1 {
		t.Fatalf("want 1 alert, got %d: %+v", len(alerts), alerts)
	}
	a := alerts[0]
	if a.RuleID != "sudo-not-in-sudoers" || a.Severity != "medium" || a.Status != detect.StatusOpen || a.EventCount != 1 {
		t.Errorf("alert fields wrong: %+v", a)
	}
	if a.Group != "host=web01 user=alice" {
		t.Errorf("group %q, want host=web01 user=alice", a.Group)
	}
	if want := time.Date(2026, 12, 7, 10, 7, 30, 0, time.UTC); !a.FirstSeen.Equal(want) || !a.LastSeen.Equal(want) {
		t.Errorf("alert times must come from the event, got first %v last %v", a.FirstSeen, a.LastSeen)
	}
	events, err := detect.NewAlertStore(db).Events(t.Context(), a.ID)
	if err != nil {
		t.Fatalf("alert events: %v", err)
	}
	if len(events) != 1 || !strings.Contains(events[0].Message, "NOT in sudoers") {
		t.Fatalf("the alert must link to the line that caused it, got %+v", events)
	}
}

func TestNormalActivityCreatesNoAlert(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, validMatch)}, line{text: allowedDeploy})
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("an allowed sudo command raised %d alert(s): %+v", len(alerts), alerts)
	}
}

func TestRepeatsInOneWindowGrowOneAlert(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, validMatch)}
	mustSend(t, db, rules, line{text: refusedAlice})
	mustSend(t, db, rules, line{text: refusedAlice2})

	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 2 {
		t.Fatalf("two attempts by one user in one hour are one incident; got %+v", alerts)
	}
	if !alerts[0].LastSeen.After(alerts[0].FirstSeen) {
		t.Errorf("last_seen must move to the newest event: %+v", alerts[0])
	}
	events, err := detect.NewAlertStore(db).Events(t.Context(), alerts[0].ID)
	if err != nil || len(events) != 2 {
		t.Fatalf("want 2 evidence lines, got %d (%v)", len(events), err)
	}
}

func TestSeparateGroupsAndWindowsGetSeparateAlerts(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, validMatch)},
		line{text: refusedAlice}, line{text: refusedBob}, line{text: refusedLater})
	if alerts := openAlerts(t, db); len(alerts) != 3 {
		t.Fatalf("want 3 alerts (alice, bob, alice three hours later), got %d: %+v", len(alerts), alerts)
	}
}

func TestResentLinesDoNotGrowTheAlert(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, validMatch)}
	batch := []line{{refusedAlice, "key-1"}, {refusedAlice2, "key-2"}}
	mustSend(t, db, rules, batch...)
	mustSend(t, db, rules, batch...)

	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].EventCount != 2 {
		t.Fatalf("a batch that is sent again must not change the alert; got %+v", alerts)
	}
}

func TestNotClauseExcludesEvents(t *testing.T) {
	db := newDB(t)
	rule := ruleFrom(t, strings.Replace(validMatch, "group_by: [host, user]", "not:\n  user: [alice]\ngroup_by: [host, user]", 1))
	mustSend(t, db, []detect.Rule{rule}, line{text: refusedAlice}, line{text: refusedBob})

	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].Group != "host=web01 user=bob" {
		t.Fatalf("alice is excluded by the not clause; want only bob, got %+v", alerts)
	}
}

func TestFailedBatchLeavesNoAlert(t *testing.T) {
	db := newDB(t)
	_, err := db.ExecContext(t.Context(), `
		CREATE TRIGGER refuse_poison BEFORE INSERT ON log_events
		WHEN NEW.message LIKE '%poison%'
		BEGIN SELECT RAISE(ABORT, 'refused by test trigger'); END`)
	if err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	err = send(t, db, []detect.Rule{ruleFrom(t, validMatch)},
		line{text: refusedAlice}, line{text: "Dec  7 10:09:00 web01 app: poison"})
	if err == nil {
		t.Fatal("the batch was accepted")
	}
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("a batch that was not stored must not leave an alert behind; got %+v", alerts)
	}
}

func TestAcknowledgeMovesAnAlertOutOfTheOpenList(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, validMatch)}, line{text: refusedAlice})
	store := detect.NewAlertStore(db)
	id := openAlerts(t, db)[0].ID

	if err := store.Acknowledge(t.Context(), id, time.Now()); err != nil {
		t.Fatalf("acknowledge: %v", err)
	}
	open, err := store.List(t.Context(), detect.StatusOpen, 10)
	if err != nil || len(open) != 0 {
		t.Fatalf("open list after acknowledge: %+v (%v)", open, err)
	}
	got, err := store.Get(t.Context(), id)
	if err != nil || got.Status != detect.StatusAcknowledged {
		t.Fatalf("alert after acknowledge: %+v (%v)", got, err)
	}
	if err := store.Acknowledge(t.Context(), "no-such-id", time.Now()); !errors.Is(err, detect.ErrAlertNotFound) {
		t.Fatalf("want ErrAlertNotFound for an unknown id, got %v", err)
	}
}

func TestRunTestsPassesAGoodRule(t *testing.T) {
	if err := detect.RunTests(t.Context(), ruleFrom(t, validMatch)); err != nil {
		t.Fatalf("a correct rule failed its own tests: %v", err)
	}
}

func TestRunTestsCatchesARuleThatFiresOnQuietActivity(t *testing.T) {
	tooWide := strings.Replace(validMatch, "  class_uid: 3003\n  status_id: 2\n  process: sudo\n", "  process: sudo\n", 1)
	err := detect.RunTests(t.Context(), ruleFrom(t, tooWide))
	if err == nil || !strings.Contains(err.Error(), "silent[0]") || !strings.Contains(err.Error(), "must stay quiet") {
		t.Fatalf("a rule that fires on allowed sudo must fail its silent test, got %v", err)
	}
}

func TestRunTestsCatchesARuleThatNeverFires(t *testing.T) {
	deaf := strings.Replace(validMatch, "  process: sudo\n", "  process: doas\n", 1)
	err := detect.RunTests(t.Context(), ruleFrom(t, deaf))
	if err == nil || !strings.Contains(err.Error(), "fires[0]") || !strings.Contains(err.Error(), "did not fire") {
		t.Fatalf("a rule that cannot fire must fail its fires test, got %v", err)
	}
}
