package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
)

func TestServerRoutes(t *testing.T) {
	provider := newTestProvider(t)
	_, token, err := agentauth.NewStore(provider.GetDB()).Create(t.Context(), "web01")
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	mux := http.NewServeMux()
	NewApp(provider, AppConfig{Logger: log.New(io.Discard, "", 0)}).setupRoutes(mux)

	cases := []struct {
		name, method, path, token string
		want                      int
	}{
		{"health is open", http.MethodGet, "/health", "", http.StatusOK},
		{"status without a token", http.MethodGet, "/api/v1/status", "", http.StatusUnauthorized},
		{"status with a wrong token", http.MethodGet, "/api/v1/status", "rvd_wrong", http.StatusUnauthorized},
		{"status with a valid token", http.MethodGet, "/api/v1/status", token, http.StatusOK},
		{"ingest without a token", http.MethodPost, "/api/v1/logs/ingest", "", http.StatusUnauthorized},
		{"removed search placeholder", http.MethodGet, "/api/v1/logs/search", "", http.StatusNotFound},
		{"enroll needs no token but refuses a wrong code", http.MethodPost, "/api/v1/agents/enroll", "", http.StatusBadRequest},
		{"enroll is POST only", http.MethodGet, "/api/v1/agents/enroll", "", http.StatusMethodNotAllowed},
	}
	for _, c := range cases {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader("{}"))
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: %s %s: want %d, got %d", c.name, c.method, c.path, c.want, rec.Code)
		}
	}
}
