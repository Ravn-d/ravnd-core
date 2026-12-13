package detect_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

func recordOf(text, key string) ingest.Record {
	return ingest.Record{
		Event: logparse.Parse(logparse.Input{
			Line: text, Collector: "syslog", AgentID: "web01", ReceivedAt: time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC), Location: time.UTC,
		}),
		Key: key,
	}
}

func TestDetectorUsesNewRulesWithoutBeingRebuilt(t *testing.T) {
	db := newDB(t)
	detector := detect.NewDetector([]detect.Rule{ruleFrom(t, bruteForce)})
	store := ingest.NewSQLiteStore(db).WithDetector(detector)

	if _, err := store.InsertBatch(t.Context(), []ingest.Record{recordOf(refusedAlice, "a")}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	if alerts := openAlerts(t, db); len(alerts) != 0 {
		t.Fatalf("the sudo rule is not loaded yet, got %+v", alerts)
	}

	detector.SetRules([]detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, validMatch)})
	if got := detector.Rules(); len(got) != 2 {
		t.Fatalf("want 2 rules after the swap, got %d", len(got))
	}
	if _, err := store.InsertBatch(t.Context(), []ingest.Record{recordOf(refusedAlice2, "b")}); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	alerts := openAlerts(t, db)
	if len(alerts) != 1 || alerts[0].RuleID != "sudo-not-in-sudoers" || alerts[0].EventCount != 1 {
		t.Fatalf("the same detector must use the new rule for new events only, got %+v", alerts)
	}
}

func TestRulesCanBeSwappedWhileEventsArrive(t *testing.T) {
	db := newDB(t)
	one := []detect.Rule{ruleFrom(t, validMatch)}
	two := []detect.Rule{ruleFrom(t, validMatch), ruleFrom(t, bruteForce)}
	detector := detect.NewDetector(one)
	store := ingest.NewSQLiteStore(db).WithDetector(detector)

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			if i%2 == 0 {
				detector.SetRules(two)
			} else {
				detector.SetRules(one)
			}
		}
	})
	for i := range 20 {
		if _, err := store.InsertBatch(t.Context(), []ingest.Record{recordOf(refusedAlice, string(rune('a'+i)))}); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}
	wg.Wait()
	if alerts := openAlerts(t, db); len(alerts) != 1 || alerts[0].EventCount != 20 {
		t.Fatalf("no event may be lost or counted twice during a swap, got %+v", alerts)
	}
}

const neverFires = `
id: never-fires
version: 1
title: looks for a line that is not in its own example
severity: medium
kind: match
match:
  process: sudo
  message_contains: "this text is in no log line"
group_by: [host]
tests:
  fires:
    - lines: ["Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"]
  silent:
    - lines: ["Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"]
`

func TestCheckAllNamesEveryRuleThatFailsItsOwnTests(t *testing.T) {
	good := []detect.Rule{ruleFrom(t, validMatch)}
	if err := detect.CheckAll(t.Context(), good); err != nil {
		t.Fatalf("rules that pass their tests must be accepted: %v", err)
	}
	err := detect.CheckAll(t.Context(), append(good, ruleFrom(t, neverFires)))
	if err == nil || !strings.Contains(err.Error(), "never-fires") || strings.Contains(err.Error(), "sudo-not-in-sudoers") {
		t.Fatalf("want an error that names only the failing rule, got %v", err)
	}
}
