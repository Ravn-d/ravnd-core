package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

const lokiCollector = "loki"

type LokiHandler struct {
	store  Store
	logger *log.Logger
}

func NewLokiHandler(store Store, logger *log.Logger) *LokiHandler {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &LokiHandler{store: store, logger: logger}
}

func (h *LokiHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	agentID, ok := agentauth.AgentID(r.Context())
	if !ok {
		http.Error(w, "agent is not authenticated", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "read the body: "+err.Error(), http.StatusBadRequest)
		return
	}
	streams, err := decodeLokiPush(r.Header.Get("Content-Type"), body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := h.store.InsertBatch(r.Context(), lokiRecords(agentID, streams)); err != nil {
		h.logger.Printf("loki push: store: %v", err)
		http.Error(w, "store the lines: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func lokiRecords(agentID string, streams []lokiStream) []Record {
	var records []Record
	for _, stream := range streams {
		loc := lokiLocation(stream.Labels["timezone"])
		for _, entry := range stream.Entries {
			ev := logparse.Parse(logparse.Input{
				Line:       entry.Line,
				Collector:  lokiCollector,
				Path:       stream.Labels["filename"],
				AgentID:    agentID,
				ReceivedAt: entry.Time,
				Location:   loc,
			})
			if ev.Host == "" {
				ev.Host = firstLabel(stream.Labels, "host", "hostname", "instance")
			}
			ev.Parsed["loki_labels"] = stream.Raw
			records = append(records, Record{Event: ev, Key: lokiKey(agentID, stream.Raw, entry)})
		}
	}
	return records
}

func lokiLocation(name string) *time.Location {
	if name == "" {
		return time.UTC
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return time.UTC
	}
	return loc
}

func firstLabel(labels map[string]string, names ...string) string {
	for _, name := range names {
		if v := labels[name]; v != "" {
			return v
		}
	}
	return ""
}

func lokiKey(agentID, labels string, entry lokiEntry) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{agentID, lokiCollector, labels, strconv.FormatInt(entry.Time.UnixNano(), 10), entry.Line}, "\x00")))
	return hex.EncodeToString(sum[:])
}
