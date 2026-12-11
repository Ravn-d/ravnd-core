package notify_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
	"github.com/Ravn-d/ravnd-core/rules"
)

const (
	ruleSudo  = "sudo-not-in-sudoers"
	ruleSu    = "su-failed"
	ruleBrute = "ssh-brute-force"
)

func newDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "notify.db")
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

func builtin(t *testing.T, id string) detect.Rule {
	t.Helper()
	loaded, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	for _, rule := range loaded {
		if rule.ID == id {
			return rule
		}
	}
	t.Fatalf("no built-in rule %s", id)
	return detect.Rule{}
}

func records(rule detect.Rule, agent string) []ingest.Record {
	received := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC)
	var out []ingest.Record
	for i, text := range rule.Tests.Fires[0].Lines {
		out = append(out, ingest.Record{
			Event: logparse.Parse(logparse.Input{
				Line: text, Collector: rule.Tests.Fires[0].Collector, AgentID: agent, ReceivedAt: received, Location: time.UTC,
			}),
			Key: agent + "/" + rule.ID + "/" + string(rune('a'+i)),
		})
	}
	return out
}

func raise(t *testing.T, db *sql.DB, ruleID string) detect.Alert {
	t.Helper()
	rule := builtin(t, ruleID)
	detector := detect.NewDetector([]detect.Rule{rule})
	if _, err := ingest.NewSQLiteStore(db).WithDetector(detector).InsertBatch(t.Context(), records(rule, "web01")); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return onlyAlert(t, db, ruleID)
}

func onlyAlert(t *testing.T, db *sql.DB, ruleID string) detect.Alert {
	t.Helper()
	alerts, err := detect.NewAlertStore(db).List(t.Context(), detect.StatusAll, 50)
	if err != nil {
		t.Fatalf("list alerts: %v", err)
	}
	for _, alert := range alerts {
		if alert.RuleID == ruleID {
			return alert
		}
	}
	t.Fatalf("rule %s raised no alert, have %+v", ruleID, alerts)
	return detect.Alert{}
}

func webhook(url string) notify.Channel {
	return notify.Channel{Kind: notify.KindWebhook, MinSeverity: "medium", Webhook: notify.WebhookSettings{URL: url, Format: notify.FormatJSON}}
}

func addChannel(t *testing.T, store *notify.Store, channel notify.Channel) notify.Channel {
	t.Helper()
	added, err := store.Add(t.Context(), channel)
	if err != nil {
		t.Fatalf("add channel: %v", err)
	}
	return added
}

var errDown = errors.New("the test endpoint is down")

type fakeSender struct {
	mu   sync.Mutex
	sent []notify.Message
	fail int
}

func (f *fakeSender) Send(_ context.Context, message notify.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail > 0 {
		f.fail--
		return errDown
	}
	f.sent = append(f.sent, message)
	return nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock {
	return &clock{now: time.Now().UTC()}
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func tick(t *testing.T, dispatcher *notify.Dispatcher) {
	t.Helper()
	if err := dispatcher.Tick(t.Context()); err != nil {
		t.Fatalf("tick: %v", err)
	}
}

func counts(t *testing.T, store *notify.Store, channelID string) notify.Counts {
	t.Helper()
	got, err := store.Counts(t.Context(), channelID)
	if err != nil {
		t.Fatalf("counts: %v", err)
	}
	return got
}
