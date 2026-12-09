package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
)

type contextKey struct{}

func AgentID(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(contextKey{}).(string)
	return id, ok
}

func WithAgentID(ctx context.Context, agentID string) context.Context {
	return context.WithValue(ctx, contextKey{}, agentID)
}

type Authenticator interface {
	Authenticate(ctx context.Context, plain string) (string, error)
}

func Require(auth Authenticator, logger *log.Logger, next http.Handler) http.Handler {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			deny(w, logger, http.StatusUnauthorized, "missing bearer token")
			return
		}
		agentID, err := auth.Authenticate(r.Context(), plain)
		if errors.Is(err, ErrUnknownToken) {
			deny(w, logger, http.StatusUnauthorized, "unknown or revoked token")
			return
		}
		if err != nil {
			logger.Printf("agent auth: %v", err)
			deny(w, logger, http.StatusInternalServerError, "authentication failed")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithAgentID(r.Context(), agentID)))
	})
}

func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

func deny(w http.ResponseWriter, logger *log.Logger, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="ravnd"`)
	}
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": reason}); err != nil {
		logger.Printf("agent auth: write response: %v", err)
	}
}
