package detect_test

import (
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

func TestBackfillFindsIncidentsInStoredEvents(t *testing.T) {
	db := newDB(t)
	lines := append(burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7"), line{text: refusedAlice}, line{text: allowedDeploy})
	mustSend(t, db, nil, lines...)
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("no rules were loaded at ingest, got %+v", alerts)
	}

	rules := []detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, validMatch)}
	examined, err := detect.Backfill(t.Context(), db, rules, time.Time{})
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if examined != 8 {
		t.Errorf("want 8 stored events examined, got %d", examined)
	}
	alerts := openAlerts(t, db)
	if len(alerts) != 2 || alerts[0].RuleID != "ssh-brute-force" || alerts[0].EventCount != 6 || alerts[1].RuleID != "sudo-not-in-sudoers" {
		t.Fatalf("want a brute force alert with 6 events and a sudo alert, got %+v", alerts)
	}
}

func TestBackfillCanRunAgainWithoutChangingAnything(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, validMatch)}
	lines := append(burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7"), line{text: refusedAlice}, line{text: refusedAlice2})
	mustSend(t, db, rules, lines...)
	before := openAlerts(t, db)

	for range 2 {
		if _, err := detect.Backfill(t.Context(), db, rules, time.Time{}); err != nil {
			t.Fatalf("backfill: %v", err)
		}
	}
	after := openAlerts(t, db)
	if len(after) != len(before) {
		t.Fatalf("backfill over events that were already checked made new alerts: before %+v, after %+v", before, after)
	}
	for i := range after {
		if after[i].ID != before[i].ID || after[i].EventCount != before[i].EventCount {
			t.Errorf("alert changed: before %+v, after %+v", before[i], after[i])
		}
	}
	if hitCount(t, db) != 6 {
		t.Errorf("want 6 hits, got %d", hitCount(t, db))
	}
}

func TestBackfillRespectsSince(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, nil, burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7")...)

	examined, err := detect.Backfill(t.Context(), db, []detect.Rule{ruleFrom(t, bruteForce)}, time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if examined != 0 || len(openAlerts(t, db)) != 0 {
		t.Fatalf("events before --since must be left alone, examined %d", examined)
	}
}

func TestBackfillKeepsParsedFields(t *testing.T) {
	db := newDB(t)
	var lines []line
	for i := range 3 {
		clock := at("10:00:00").Add(time.Duration(i) * 2 * time.Second).Format("15:04:05")
		lines = append(lines, pamFailure(clock, "root", "203.0.113.7"), failed(clock, "root", "203.0.113.7"))
	}
	mustSend(t, db, nil, lines...)

	if _, err := detect.Backfill(t.Context(), db, []detect.Rule{ruleFrom(t, bruteForce)}, time.Time{}); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if alerts := openAlerts(t, db); len(alerts) != 0 || hitCount(t, db) != 3 {
		t.Fatalf("supporting PAM lines must stay excluded when events are read back; got %d hits, %+v", hitCount(t, db), alerts)
	}
}
