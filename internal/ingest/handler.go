package ingest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

const maxBodyBytes = 16 << 20

type Store interface {
	InsertEvent(ctx context.Context, ev logparse.Event) error
}

type agentLog struct {
	Timestamp time.Time         `json:"timestamp"`
	Source    string            `json:"source"`
	Level     string            `json:"level"`
	Message   string            `json:"message"`
	Labels    map[string]string `json:"labels"`
}

type agentBatch struct {
	SessionID string     `json:"session_id"`
	AgentID   string     `json:"agent_id"`
	Timezone  string     `json:"timezone"`
	Timestamp time.Time  `json:"timestamp"`
	Logs      []agentLog `json:"logs"`
}

type Handler struct {
	store  Store
	logger *log.Logger
}

func NewHandler(store Store, logger *log.Logger) *Handler {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Handler{store: store, logger: logger}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tokenAgent, ok := agentauth.AgentID(r.Context())
	if !ok {
		h.reply(w, http.StatusUnauthorized, map[string]interface{}{"error": "agent is not authenticated"})
		return
	}
	var batch agentBatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&batch); err != nil {
		h.reply(w, http.StatusBadRequest, map[string]interface{}{"error": "invalid payload: " + err.Error()})
		return
	}
	if batch.AgentID == "" {
		batch.AgentID = tokenAgent
	}
	if batch.AgentID != tokenAgent {
		h.reply(w, http.StatusForbidden, map[string]interface{}{"error": "agent_id does not match the token"})
		return
	}
	stored, err := h.storeBatch(r.Context(), batch)
	if err != nil {
		h.reply(w, http.StatusInternalServerError, map[string]interface{}{"error": err.Error(), "stored": stored})
		return
	}
	h.reply(w, http.StatusAccepted, map[string]interface{}{"status": "accepted", "agent_id": batch.AgentID, "stored": stored})
}

func (h *Handler) storeBatch(ctx context.Context, batch agentBatch) (int, error) {
	loc := h.batchLocation(batch.Timezone)
	for i, entry := range batch.Logs {
		received := entry.Timestamp
		if received.IsZero() {
			received = batch.Timestamp
		}
		ev := logparse.Parse(logparse.Input{
			Line:       entry.Message,
			Collector:  entry.Labels["collector"],
			Path:       entry.Labels["path"],
			AgentID:    batch.AgentID,
			ReceivedAt: received,
			Location:   loc,
		})
		if err := h.store.InsertEvent(ctx, ev); err != nil {
			return i, fmt.Errorf("store log %d: %w", i, err)
		}
	}
	return len(batch.Logs), nil
}

func (h *Handler) batchLocation(name string) *time.Location {
	if name == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		h.logger.Printf("ingest: unknown agent time zone %q, using UTC: %v", name, err)
		return time.UTC
	}
	return loc
}

func (h *Handler) reply(w http.ResponseWriter, status int, body map[string]interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.Printf("ingest: write response: %v", err)
	}
}
