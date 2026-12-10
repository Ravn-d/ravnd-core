package ingest_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

func newIngestDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "ingest.db")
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

type positioned struct {
	position string
	message  string
}

func batchBody(t *testing.T, agent string, lines ...positioned) string {
	t.Helper()
	logs := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		labels := map[string]string{"collector": "syslog", "path": "/var/log/auth.log"}
		if l.position != "" {
			labels["position"] = l.position
		}
		logs = append(logs, map[string]any{"timestamp": "2026-12-09T10:00:00Z", "message": l.message, "labels": labels})
	}
	body, err := json.Marshal(map[string]any{"agent_id": agent, "timezone": "UTC", "logs": logs})
	if err != nil {
		t.Fatalf("encode batch: %v", err)
	}
	return string(body)
}

func sshLine(n int) string {
	return fmt.Sprintf("Dec  9 10:00:%02d web01 sshd[%d]: Failed password for root from 203.0.113.9 port %d ssh2", n, 1000+n, 40000+n)
}

func rowCount(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM log_events").Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

func mustAccept(t *testing.T, db *sql.DB, agent, body string) map[string]any {
	t.Helper()
	rec := postAs(t, ingest.NewSQLiteStore(db), agent, body)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var reply map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode reply: %v", err)
	}
	return reply
}

func TestResentBatchIsStoredOnce(t *testing.T) {
	db := newIngestDB(t)
	body := batchBody(t, "web01", positioned{"file:77:0", sshLine(1)}, positioned{"file:77:95", sshLine(2)})

	first := mustAccept(t, db, "web01", body)
	second := mustAccept(t, db, "web01", body)

	if got := rowCount(t, db); got != 2 {
		t.Fatalf("want 2 rows after the same batch arrives twice, got %d", got)
	}
	if first["stored"] != float64(2) || first["duplicates"] != float64(0) {
		t.Errorf("first reply: want stored 2, duplicates 0, got %v", first)
	}
	if second["stored"] != float64(0) || second["duplicates"] != float64(2) {
		t.Errorf("second reply: want stored 0, duplicates 2, got %v", second)
	}
}

func TestOverlappingBatchesStoreEachLineOnce(t *testing.T) {
	db := newIngestDB(t)
	lines := []positioned{
		{"file:77:0", sshLine(1)}, {"file:77:95", sshLine(2)}, {"file:77:190", sshLine(3)},
		{"file:77:285", sshLine(4)}, {"file:77:380", sshLine(5)},
	}
	mustAccept(t, db, "web01", batchBody(t, "web01", lines[:3]...))
	mustAccept(t, db, "web01", batchBody(t, "web01", lines[1:]...))

	if got := rowCount(t, db); got != 5 {
		t.Fatalf("want 5 rows from two overlapping batches, got %d", got)
	}
}

func TestSamePositionFromTwoAgentsIsStoredTwice(t *testing.T) {
	db := newIngestDB(t)
	line := positioned{"file:77:0", sshLine(1)}
	mustAccept(t, db, "web01", batchBody(t, "web01", line))
	mustAccept(t, db, "db01", batchBody(t, "db01", line))

	if got := rowCount(t, db); got != 2 {
		t.Fatalf("two agents may share a position; want 2 rows, got %d", got)
	}
}

func TestReusedPositionWithNewTextIsStored(t *testing.T) {
	db := newIngestDB(t)
	mustAccept(t, db, "web01", batchBody(t, "web01", positioned{"file:77:0", sshLine(1)}))
	mustAccept(t, db, "web01", batchBody(t, "web01", positioned{"file:77:0", sshLine(2)}))

	if got := rowCount(t, db); got != 2 {
		t.Fatalf("a rotated file can reuse a position with a new line; want 2 rows, got %d", got)
	}
}

func TestLinesWithoutPositionAreAlwaysStored(t *testing.T) {
	db := newIngestDB(t)
	body := batchBody(t, "web01", positioned{"", sshLine(1)})
	mustAccept(t, db, "web01", body)
	mustAccept(t, db, "web01", body)

	if got := rowCount(t, db); got != 2 {
		t.Fatalf("agents that send no position keep the old behaviour; want 2 rows, got %d", got)
	}
}

func TestFailedBatchStoresNothing(t *testing.T) {
	db := newIngestDB(t)
	_, err := db.ExecContext(t.Context(), `
		CREATE TRIGGER refuse_poison BEFORE INSERT ON log_events
		WHEN NEW.message LIKE '%poison%'
		BEGIN SELECT RAISE(ABORT, 'refused by test trigger'); END`)
	if err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	body := batchBody(t, "web01",
		positioned{"file:77:0", sshLine(1)},
		positioned{"file:77:95", "Dec  9 10:00:02 web01 app: poison"},
		positioned{"file:77:190", sshLine(3)})

	rec := postAs(t, ingest.NewSQLiteStore(db), "web01", body)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500 when a line cannot be stored", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "refused by test trigger") {
		t.Errorf("reply %q does not report the cause", rec.Body.String())
	}
	if got := rowCount(t, db); got != 0 {
		t.Fatalf("a failed batch must leave nothing behind so a retry cannot duplicate; got %d rows", got)
	}
}
