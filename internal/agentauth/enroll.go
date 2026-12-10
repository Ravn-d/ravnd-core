package agentauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"sync"
	"time"
)

const (
	enrollBodyLimit   = 4 << 10
	EnrollMaxFailures = 10
	EnrollWindow      = time.Minute
)

type Enroller interface {
	Enroll(ctx context.Context, code, agentID string) (string, error)
}

type EnrollHandler struct {
	store    Enroller
	logger   *log.Logger
	mu       sync.Mutex
	failures []time.Time
	now      func() time.Time
}

func NewEnrollHandler(store Enroller, logger *log.Logger) *EnrollHandler {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &EnrollHandler{store: store, logger: logger, now: time.Now}
}

func (h *EnrollHandler) SetClock(now func() time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.now = now
}

func (h *EnrollHandler) locked() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	cutoff := h.now().Add(-EnrollWindow)
	kept := h.failures[:0]
	for _, at := range h.failures {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	h.failures = kept
	return len(h.failures) >= EnrollMaxFailures
}

func (h *EnrollHandler) recordFailure() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failures = append(h.failures, h.now())
}

type enrollRequest struct {
	Code    string `json:"code"`
	AgentID string `json:"agent_id"`
}

func (h *EnrollHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.locked() {
		h.reply(w, http.StatusTooManyRequests, map[string]string{"error": "too many wrong join codes; wait one minute"})
		return
	}
	var req enrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, enrollBodyLimit)).Decode(&req); err != nil {
		h.reply(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	token, err := h.store.Enroll(r.Context(), req.Code, req.AgentID)
	switch {
	case err == nil:
		h.logger.Printf("enroll: agent %s enrolled", req.AgentID)
		h.reply(w, http.StatusOK, map[string]string{"agent_id": req.AgentID, "token": token})
	case errors.Is(err, ErrInvalidJoinCode):
		h.recordFailure()
		h.logger.Printf("enroll: refused a wrong, used or expired join code for agent %q", req.AgentID)
		h.reply(w, http.StatusUnauthorized, map[string]string{"error": ErrInvalidJoinCode.Error()})
	case errors.Is(err, ErrAgentEnrolled):
		h.reply(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, ErrBadAgentID):
		h.reply(w, http.StatusBadRequest, map[string]string{"error": ErrBadAgentID.Error()})
	default:
		h.logger.Printf("enroll: %v", err)
		h.reply(w, http.StatusInternalServerError, map[string]string{"error": "enrollment failed"})
	}
}

func (h *EnrollHandler) reply(w http.ResponseWriter, status int, body map[string]string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Printf("enroll: write response: %v", err)
	}
}
