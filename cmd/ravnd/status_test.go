package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
)

type statusReply struct {
	Status      string `json:"status"`
	LogCount    int    `json:"log_count"`
	AgentID     string `json:"agent_id"`
	AgentEvents int    `json:"agent_events"`
}

func askStatus(t *testing.T, mux *http.ServeMux, token string) statusReply {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status: got %d: %s", rec.Code, rec.Body.String())
	}
	var reply statusReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatalf("decode status %q: %v", rec.Body.String(), err)
	}
	return reply
}

func TestStatusTellsAnAgentHowManyOfItsLinesArrived(t *testing.T) {
	provider := newTestProvider(t)
	store := agentauth.NewStore(provider.GetDB())
	_, web, err := store.Create(t.Context(), "web01")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	_, db, err := store.Create(t.Context(), "db01")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	mux := http.NewServeMux()
	NewApp(provider, AppConfig{Logger: log.New(io.Discard, "", 0)}).setupRoutes(mux)

	before := askStatus(t, mux, web)
	if before.AgentID != "web01" || before.AgentEvents != 0 || before.Status != "running" {
		t.Fatalf("before any line: got %+v", before)
	}

	batch := `{"agent_id":"web01","timezone":"UTC","timestamp":"2026-12-10T12:00:00Z","count":2,"logs":[
		{"timestamp":"2026-12-10T12:00:00Z","message":"Dec 10 12:00:00 web01 sshd[1]: Accepted password for alice from 192.0.2.7 port 1 ssh2","labels":{"collector":"syslog","path":"/var/log/auth.log"}},
		{"timestamp":"2026-12-10T12:00:01Z","message":"Dec 10 12:00:01 web01 sshd[2]: Accepted password for bob from 192.0.2.8 port 2 ssh2","labels":{"collector":"syslog","path":"/var/log/auth.log"}}]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logs/ingest", strings.NewReader(batch))
	req.Header.Set("Authorization", "Bearer "+web)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest: got %d: %s", rec.Code, rec.Body.String())
	}

	if after := askStatus(t, mux, web); after.AgentEvents != 2 || after.LogCount != 2 {
		t.Fatalf("web01 sent 2 lines, got %+v", after)
	}
	if other := askStatus(t, mux, db); other.AgentID != "db01" || other.AgentEvents != 0 {
		t.Fatalf("db01 sent nothing and must not see the lines of web01 as its own, got %+v", other)
	}
}
