package agentauth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
)

func protected(t *testing.T, store *agentauth.Store, seen *string) http.Handler {
	t.Helper()
	return agentauth.Require(store, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agent, ok := agentauth.AgentID(r.Context())
		if !ok {
			t.Errorf("handler ran without an agent identity")
		}
		*seen = agent
		w.WriteHeader(http.StatusAccepted)
	}))
}

func call(handler http.Handler, authorization string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/logs/ingest", nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRequestsWithoutAValidTokenNeverReachTheHandler(t *testing.T) {
	store, _ := openStore(t)
	_, plain := createToken(t, store, "jetson01")
	var seen string
	handler := protected(t, store, &seen)
	for _, header := range []string{"", "Bearer", "Basic " + plain, "Bearer rvd_wrong", plain} {
		rec := call(handler, header)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("header %q: status %d, want 401", header, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("header %q: 401 without WWW-Authenticate", header)
		}
	}
	if seen != "" {
		t.Fatalf("handler ran for agent %q", seen)
	}
}

func TestValidTokenPassesTheAgentIdentity(t *testing.T) {
	store, _ := openStore(t)
	_, plain := createToken(t, store, "jetson01")
	var seen string
	if rec := call(protected(t, store, &seen), "Bearer "+plain); rec.Code != http.StatusAccepted {
		t.Fatalf("status %d, want 202", rec.Code)
	}
	if seen != "jetson01" {
		t.Fatalf("handler saw agent %q, want jetson01", seen)
	}
}
