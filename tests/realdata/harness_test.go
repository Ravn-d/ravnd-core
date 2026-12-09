package realdata_test

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

type fixture struct {
	Name      string            `json:"-"`
	Collector string            `json:"collector"`
	Path      string            `json:"path"`
	AgentID   string            `json:"agent_id"`
	SentAt    time.Time         `json:"sent_at"`
	Line      string            `json:"line"`
	Expect    map[string]string `json:"expect"`
}

func loadFixtures(t *testing.T, pattern string) []fixture {
	t.Helper()
	paths, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob %s: %v", pattern, err)
	}
	if len(paths) == 0 {
		t.Fatalf("no fixtures match %s", pattern)
	}
	fixtures := make([]fixture, 0, len(paths))
	for _, path := range paths {
		fixtures = append(fixtures, readFixture(t, path))
	}
	return fixtures
}

func readFixture(t *testing.T, path string) fixture {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var f fixture
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	f.Name = strings.TrimSuffix(filepath.Base(path), ".json")
	return f
}

func openDB(t *testing.T) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "ravnd.db")
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close sqlite: %v", err)
		}
	})
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return provider.GetDB()
}

func collectorSource(f fixture) string {
	switch f.Collector {
	case "syslog":
		return "syslog:" + f.Path
	case "file_monitor":
		return "file:" + f.Path
	default:
		return f.Collector
	}
}

func agentPayload(f fixture) map[string]interface{} {
	entry := map[string]interface{}{
		"timestamp": f.SentAt,
		"source":    collectorSource(f),
		"level":     "info",
		"message":   f.Line,
		"labels":    map[string]string{"collector": f.Collector, "path": f.Path},
		"metadata":  map[string]interface{}{},
	}
	return map[string]interface{}{
		"session_id": "fixture-session",
		"agent_id":   f.AgentID,
		"timezone":   "UTC",
		"logs":       []interface{}{entry},
		"timestamp":  f.SentAt,
		"count":      1,
	}
}

func postBatch(t *testing.T, db *sql.DB, f fixture) {
	t.Helper()
	body, err := json.Marshal(agentPayload(f))
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	tokens := agentauth.NewStore(db)
	_, plain, err := tokens.Create(t.Context(), f.AgentID)
	if err != nil {
		t.Fatalf("create agent token: %v", err)
	}
	handler := agentauth.Require(tokens, nil, ingest.NewHandler(ingest.NewSQLiteStore(db), nil))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logs/ingest", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+plain)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest status %d: %s", rec.Code, rec.Body.String())
	}
}

func checkRow(t *testing.T, f fixture, got map[string]string) {
	t.Helper()
	want := map[string]string{"raw_log": f.Line}
	for key, value := range f.Expect {
		want[key] = value
	}
	keys := make([]string, 0, len(want))
	for key := range want {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if got[key] != want[key] {
			t.Errorf("%s: got %q, want %q", key, got[key], want[key])
		}
	}
}
