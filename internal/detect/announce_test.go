package detect_test

import (
	"database/sql"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

func announceFlags(t *testing.T, db *sql.DB) []bool {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), `SELECT announce FROM alerts ORDER BY created_at, id`)
	if err != nil {
		t.Fatalf("read announce: %v", err)
	}
	defer func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close rows: %v", err)
		}
	}()
	var flags []bool
	for rows.Next() {
		var flag bool
		if err := rows.Scan(&flag); err != nil {
			t.Fatalf("scan announce: %v", err)
		}
		flags = append(flags, flag)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read announce: %v", err)
	}
	return flags
}

func TestAlertsFoundAtIngestAreAnnounced(t *testing.T) {
	db := newDB(t)
	rules := []detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, validMatch)}
	lines := append(burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7"), line{text: refusedAlice})
	mustSend(t, db, rules, lines...)

	flags := announceFlags(t, db)
	if len(flags) != 2 || !flags[0] || !flags[1] {
		t.Fatalf("a match alert and a threshold alert found at ingest must both be announced, got %v", flags)
	}
}

func TestAlertsFoundInHistoryAreNotAnnounced(t *testing.T) {
	db := newDB(t)
	lines := append(burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7"), line{text: refusedAlice})
	mustSend(t, db, nil, lines...)

	rules := []detect.Rule{ruleFrom(t, bruteForce), ruleFrom(t, validMatch)}
	if _, err := detect.Backfill(t.Context(), db, rules, time.Time{}); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	flags := announceFlags(t, db)
	if len(flags) != 2 || flags[0] || flags[1] {
		t.Fatalf("alerts found by replaying history must not be announced, got %v", flags)
	}
}

func TestEvidenceGivesTheAlertWithItsFirstLines(t *testing.T) {
	db := newDB(t)
	mustSend(t, db, []detect.Rule{ruleFrom(t, bruteForce)}, burst(at("10:00:00"), time.Second, 6, "root", "203.0.113.7")...)
	alerts := openAlerts(t, db)
	if len(alerts) != 1 {
		t.Fatalf("want one alert, got %+v", alerts)
	}
	store := detect.NewAlertStore(db)

	all, err := store.Evidence(t.Context(), alerts[0], 10)
	if err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if all.ID != alerts[0].ID || len(all.Events) != 6 {
		t.Fatalf("want the alert with its 6 lines, got %+v", all)
	}
	few, err := store.Evidence(t.Context(), alerts[0], 2)
	if err != nil {
		t.Fatalf("evidence: %v", err)
	}
	if len(few.Events) != 2 || !few.Events[0].Timestamp.Before(few.Events[1].Timestamp) {
		t.Fatalf("want the 2 oldest lines in order, got %+v", few.Events)
	}
}

func TestSeverityRankOrdersTheLevels(t *testing.T) {
	previous := 0
	for _, name := range []string{"info", "low", "medium", "high", "critical"} {
		rank, err := detect.SeverityRank(name)
		if err != nil || rank <= previous {
			t.Fatalf("severity %s: rank %d after %d, err %v", name, rank, previous, err)
		}
		previous = rank
	}
	if _, err := detect.SeverityRank("urgent"); err == nil {
		t.Fatal("an unknown severity must be an error")
	}
}
