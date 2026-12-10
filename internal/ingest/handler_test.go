package ingest_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

var errDiskFull = errors.New("disk full")

type recordingStore struct {
	events []logparse.Event
	err    error
}

func (s *recordingStore) InsertBatch(_ context.Context, records []ingest.Record) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	for _, record := range records {
		s.events = append(s.events, record.Event)
	}
	return len(records), nil
}

func post(t *testing.T, store ingest.Store, body string) *httptest.ResponseRecorder {
	t.Helper()
	return postAs(t, store, "a1", body)
}

func postAs(t *testing.T, store ingest.Store, agent, body string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logs/ingest", strings.NewReader(body))
	if agent != "" {
		req = req.WithContext(agentauth.WithAgentID(req.Context(), agent))
	}
	ingest.NewHandler(store, nil).ServeHTTP(rec, req)
	return rec
}

func TestMalformedPayloadIsRejected(t *testing.T) {
	store := &recordingStore{}
	rec := post(t, store, `{"logs": [`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	if len(store.events) != 0 {
		t.Fatalf("stored %d events from a malformed payload", len(store.events))
	}
}

func TestStoreFailureIsReported(t *testing.T) {
	store := &recordingStore{err: errDiskFull}
	rec := post(t, store, `{"agent_id":"a1","logs":[{"message":"hello"}]}`)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500 when the store fails", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "disk full") {
		t.Fatalf("response %q does not report the store error", rec.Body.String())
	}
}

func TestUnknownTimeZoneFallsBackToUTC(t *testing.T) {
	store := &recordingStore{}
	body := `{"agent_id":"a1","timezone":"Mars/Olympus","timestamp":"2026-12-07T10:01:03Z",
		"logs":[{"message":"Dec  7 10:01:02 web01 sshd[1]: Invalid user x from 203.0.113.7 port 1"}]}`
	if rec := post(t, store, body); rec.Code != http.StatusAccepted {
		t.Fatalf("status %d, want 202", rec.Code)
	}
	if len(store.events) != 1 || store.events[0].Timestamp.Hour() != 10 {
		t.Fatalf("events %+v, want one event at 10:01:02 UTC", store.events)
	}
}

func TestUnauthenticatedRequestIsRefused(t *testing.T) {
	store := &recordingStore{}
	rec := postAs(t, store, "", `{"agent_id":"a1","logs":[{"message":"hello"}]}`)
	if rec.Code != http.StatusUnauthorized || len(store.events) != 0 {
		t.Fatalf("status %d with %d stored events, want 401 and nothing stored", rec.Code, len(store.events))
	}
}

func TestTokenCannotWriteAsAnotherAgent(t *testing.T) {
	store := &recordingStore{}
	rec := postAs(t, store, "a1", `{"agent_id":"someone-else","logs":[{"message":"hello"}]}`)
	if rec.Code != http.StatusForbidden || len(store.events) != 0 {
		t.Fatalf("status %d with %d stored events, want 403 and nothing stored", rec.Code, len(store.events))
	}
}

func TestMissingAgentIDTakesTheTokenAgent(t *testing.T) {
	store := &recordingStore{}
	rec := postAs(t, store, "a1", `{"logs":[{"message":"hello"}]}`)
	if rec.Code != http.StatusAccepted || len(store.events) != 1 || store.events[0].AgentID != "a1" {
		t.Fatalf("status %d events %+v, want one event from a1", rec.Code, store.events)
	}
}
