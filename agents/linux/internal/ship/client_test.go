package ship_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/ship"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
)

type captured struct {
	auth  string
	path  string
	batch map[string]interface{}
}

func server(t *testing.T, status int) (*httptest.Server, *captured) {
	t.Helper()
	got := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.auth = r.Header.Get("Authorization")
		got.path = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&got.batch); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func sample() []source.Record {
	return []source.Record{{
		ReadAt:    time.Date(2026, 12, 8, 22, 41, 50, 0, time.UTC),
		Message:   "Dec  8 22:41:49 jetson01 su[11664]: FAILED su for labadmin by susie",
		Collector: "syslog",
		Path:      "/var/log/auth.log",
	}}
}

func TestSendMatchesTheIngestContract(t *testing.T) {
	srv, got := server(t, http.StatusAccepted)
	client := ship.NewClient(srv.URL+"/", "secret-token", "jetson01", "Etc/UTC", nil)
	if err := client.Send(t.Context(), sample()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got.path != "/api/v1/logs/ingest" || got.auth != "Bearer secret-token" {
		t.Fatalf("path %q auth %q", got.path, got.auth)
	}
	if got.batch["agent_id"] != "jetson01" || got.batch["timezone"] != "Etc/UTC" {
		t.Fatalf("batch header fields %v", got.batch)
	}
	logs, ok := got.batch["logs"].([]interface{})
	if !ok || len(logs) != 1 {
		t.Fatalf("logs %v, want one entry", got.batch["logs"])
	}
	entry, ok := logs[0].(map[string]interface{})
	if !ok || entry["message"] != sample()[0].Message || entry["timestamp"] != "2026-12-08T22:41:50Z" {
		t.Fatalf("entry %v", logs[0])
	}
	labels, ok := entry["labels"].(map[string]interface{})
	if !ok || labels["collector"] != "syslog" || labels["path"] != "/var/log/auth.log" {
		t.Fatalf("labels %v", entry["labels"])
	}
}

func TestSendWithoutTokenSendsNoAuthorization(t *testing.T) {
	srv, got := server(t, http.StatusAccepted)
	if err := ship.NewClient(srv.URL, "", "a", "UTC", nil).Send(t.Context(), sample()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got.auth != "" {
		t.Fatalf("authorization %q, want none", got.auth)
	}
}

func TestSendReportsRejection(t *testing.T) {
	srv, _ := server(t, http.StatusUnauthorized)
	err := ship.NewClient(srv.URL, "wrong", "a", "UTC", nil).Send(t.Context(), sample())
	if !errors.Is(err, ship.ErrRejected) {
		t.Fatalf("error %v, want ErrRejected", err)
	}
}

func TestSendCarriesThePositionLabel(t *testing.T) {
	srv, got := server(t, http.StatusAccepted)
	records := sample()
	records[0].Position = "file:77:1024"
	if err := ship.NewClient(srv.URL, "secret-token", "jetson01", "Etc/UTC", nil).Send(t.Context(), records); err != nil {
		t.Fatalf("send: %v", err)
	}
	logs, ok := got.batch["logs"].([]interface{})
	if !ok || len(logs) != 1 {
		t.Fatalf("logs %v, want one entry", got.batch["logs"])
	}
	entry, ok := logs[0].(map[string]interface{})
	if !ok {
		t.Fatalf("log entry is %T", logs[0])
	}
	labels, ok := entry["labels"].(map[string]interface{})
	if !ok || labels["position"] != "file:77:1024" {
		t.Fatalf("labels %v, want position file:77:1024", entry["labels"])
	}
}
