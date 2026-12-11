package notify_test

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/notify"
)

type bench struct {
	db         *sql.DB
	store      *notify.Store
	sender     *fakeSender
	clock      *clock
	dispatcher *notify.Dispatcher
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{db: newDB(t), sender: &fakeSender{}, clock: newClock()}
	b.store = notify.NewStore(b.db)
	b.dispatcher = notify.NewDispatcher(b.db, nil).WithClock(b.clock.Now).
		WithSenders(func(notify.Channel) (notify.Sender, error) { return b.sender, nil })
	return b
}

func TestNewAlertIsDeliveredOnce(t *testing.T) {
	b := newBench(t)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	alert := raise(t, b.db, ruleSudo)

	tick(t, b.dispatcher)
	tick(t, b.dispatcher)
	if b.sender.count() != 1 {
		t.Fatalf("want exactly one message, got %d", b.sender.count())
	}
	message := b.sender.sent[0]
	if message.AlertID != alert.ID || message.RuleID != ruleSudo || len(message.Lines) == 0 {
		t.Fatalf("the message must describe the alert with its log lines, got %+v", message)
	}
	if got := counts(t, b.store, channel.ID); got.Sent != 1 || got.Waiting != 0 || got.Failed != 0 {
		t.Fatalf("want one sent, got %+v", got)
	}
}

func TestMoreEventsOfTheSameIncidentDoNotSendAgain(t *testing.T) {
	b := newBench(t)
	addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	raise(t, b.db, ruleSudo)
	tick(t, b.dispatcher)

	rule := builtin(t, ruleSudo)
	more := records(rule, "web01")
	for i := range more {
		more[i].Key += "/again"
	}
	if _, err := ingest.NewSQLiteStore(b.db).WithDetector(detect.NewDetector([]detect.Rule{rule})).InsertBatch(t.Context(), more); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if alert := onlyAlert(t, b.db, ruleSudo); alert.EventCount < 2 {
		t.Fatalf("setup: the second batch must join the alert, got %+v", alert)
	}
	tick(t, b.dispatcher)
	if b.sender.count() != 1 {
		t.Fatalf("one incident is one message, got %d", b.sender.count())
	}
}

func TestAlertBelowTheMinimumSeverityIsSkipped(t *testing.T) {
	b := newBench(t)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	raise(t, b.db, ruleSu)
	raise(t, b.db, ruleBrute)

	tick(t, b.dispatcher)
	if b.sender.count() != 1 || b.sender.sent[0].RuleID != ruleBrute {
		t.Fatalf("only the high alert passes a medium minimum, got %+v", b.sender.sent)
	}
	if got := counts(t, b.store, channel.ID); got.Sent != 1 || got.Skipped != 1 {
		t.Fatalf("want one sent and one skipped, got %+v", got)
	}
}

func TestAlertsFromBeforeTheChannelAreSkipped(t *testing.T) {
	b := newBench(t)
	raise(t, b.db, ruleSudo)
	time.Sleep(5 * time.Millisecond)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))

	tick(t, b.dispatcher)
	if b.sender.count() != 0 {
		t.Fatalf("adding a channel must not send old alerts, got %d", b.sender.count())
	}
	if got := counts(t, b.store, channel.ID); got.Skipped != 1 {
		t.Fatalf("want the old alert recorded as skipped, got %+v", got)
	}
}

func TestAlertsFoundInHistoryAreSkipped(t *testing.T) {
	b := newBench(t)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	rule := builtin(t, ruleSudo)
	if _, err := ingest.NewSQLiteStore(b.db).InsertBatch(t.Context(), records(rule, "web01")); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := detect.Backfill(t.Context(), b.db, []detect.Rule{rule}, time.Time{}); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	onlyAlert(t, b.db, ruleSudo)

	tick(t, b.dispatcher)
	if b.sender.count() != 0 || counts(t, b.store, channel.ID).Skipped != 1 {
		t.Fatalf("replaying history must not send messages, sent %d, %+v", b.sender.count(), counts(t, b.store, channel.ID))
	}
}

func TestFailedSendIsTriedAgainAfterAWait(t *testing.T) {
	b := newBench(t)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	raise(t, b.db, ruleSudo)
	b.sender.fail = 1

	tick(t, b.dispatcher)
	if got := counts(t, b.store, channel.ID); b.sender.count() != 0 || got.Waiting != 1 {
		t.Fatalf("a failed send must wait for a retry, sent %d, %+v", b.sender.count(), got)
	}
	tick(t, b.dispatcher)
	if b.sender.count() != 0 {
		t.Fatal("the retry must not happen before its wait is over")
	}
	b.clock.Advance(notify.RetryWaits[0] + time.Second)
	tick(t, b.dispatcher)
	if got := counts(t, b.store, channel.ID); b.sender.count() != 1 || got.Sent != 1 || got.Waiting != 0 {
		t.Fatalf("the retry must deliver, sent %d, %+v", b.sender.count(), got)
	}
}

func TestSendingStopsAfterTheLastRetry(t *testing.T) {
	b := newBench(t)
	channel := addChannel(t, b.store, webhook("https://ntfy.example.lan/topic"))
	raise(t, b.db, ruleSudo)
	b.sender.fail = 100

	for range len(notify.RetryWaits) + 3 {
		tick(t, b.dispatcher)
		b.clock.Advance(time.Hour)
	}
	got := counts(t, b.store, channel.ID)
	if got.Failed != 1 || got.Waiting != 0 || b.sender.fail != 100-(len(notify.RetryWaits)+1) {
		t.Fatalf("want %d attempts and then a failed record, got %+v with %d failures left", len(notify.RetryWaits)+1, got, b.sender.fail)
	}
	failures, err := b.store.Failures(t.Context(), channel.ID, 5)
	if err != nil || len(failures) != 1 || !strings.Contains(failures[0].Error, "down") {
		t.Fatalf("the reason of the failure must be kept, got %+v, %v", failures, err)
	}
}

func TestEachChannelGetsTheAlertAndOneBadChannelDoesNotBlockTheOther(t *testing.T) {
	db := newDB(t)
	store := notify.NewStore(db)
	good := addChannel(t, store, webhook("https://good.example.lan/topic"))
	bad := addChannel(t, store, webhook("https://bad.example.lan/topic"))
	senders := map[string]*fakeSender{good.ID: {}, bad.ID: {fail: 100}}
	dispatcher := notify.NewDispatcher(db, nil).WithSenders(func(c notify.Channel) (notify.Sender, error) { return senders[c.ID], nil })
	raise(t, db, ruleSudo)

	tick(t, dispatcher)
	if senders[good.ID].count() != 1 || counts(t, store, good.ID).Sent != 1 || counts(t, store, bad.ID).Waiting != 1 {
		t.Fatalf("good %+v, bad %+v", counts(t, store, good.ID), counts(t, store, bad.ID))
	}
}

func TestChannelThatCannotBeBuiltIsReportedAndTheRestGoesOn(t *testing.T) {
	db := newDB(t)
	store := notify.NewStore(db)
	broken := addChannel(t, store, webhook("https://broken.example.lan/topic"))
	fine := addChannel(t, store, webhook("https://fine.example.lan/topic"))
	sender := &fakeSender{}
	dispatcher := notify.NewDispatcher(db, nil).WithSenders(func(c notify.Channel) (notify.Sender, error) {
		if c.ID == broken.ID {
			return nil, errDown
		}
		return sender, nil
	})
	raise(t, db, ruleSudo)

	if err := dispatcher.Tick(t.Context()); err == nil {
		t.Fatal("a channel that cannot be used must be reported")
	}
	if sender.count() != 1 || counts(t, store, fine.ID).Sent != 1 {
		t.Fatalf("the working channel must still deliver, got %d", sender.count())
	}
}
