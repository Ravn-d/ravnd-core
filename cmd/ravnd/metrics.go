package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/internal/settings"
)

const settingMetricsListen = "metrics.listen"

var classNames = map[int]string{
	logparse.ClassUnknown:          "unknown",
	logparse.ClassFileActivity:     "file",
	logparse.ClassProcessActivity:  "process",
	logparse.ClassDetectionFinding: "finding",
	logparse.ClassAccountChange:    "account",
	logparse.ClassAuthentication:   "authentication",
	logparse.ClassAuthorizeSession: "authorization",
	logparse.ClassNetworkActivity:  "network",
	logparse.ClassHTTPActivity:     "http",
	logparse.ClassDNSActivity:      "dns",
}

type metricsCounters struct {
	mu      sync.Mutex
	events  map[string]uint64
	refused map[string]uint64
}

func newMetricsCounters() *metricsCounters {
	return &metricsCounters{events: map[string]uint64{}, refused: map[string]uint64{}}
}

func (m *metricsCounters) addEvents(records []ingest.Record) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range records {
		name, ok := classNames[r.Event.ClassUID]
		if !ok {
			name = "other"
		}
		m.events[name]++
	}
}

func (m *metricsCounters) addRefused(reason string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refused[reason]++
}

func (m *metricsCounters) snapshot() (map[string]uint64, map[string]uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	events, refused := map[string]uint64{}, map[string]uint64{}
	for k, v := range m.events {
		events[k] = v
	}
	for k, v := range m.refused {
		refused[k] = v
	}
	return events, refused
}

type countingStore struct {
	inner    ingest.Store
	counters *metricsCounters
}

func (s countingStore) InsertBatch(ctx context.Context, records []ingest.Record) (int, error) {
	s.counters.addEvents(records)
	return s.inner.InsertBatch(ctx, records)
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (a *App) countRefusals(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		switch {
		case rec.status == http.StatusUnauthorized:
			a.metrics.addRefused("token")
		case rec.status == http.StatusForbidden && a.receiverOff.Load():
			a.metrics.addRefused("receiver_off")
		case rec.status == http.StatusForbidden:
			a.metrics.addRefused("forbidden")
		case rec.status == http.StatusBadRequest || rec.status == http.StatusRequestEntityTooLarge:
			a.metrics.addRefused("bad_payload")
		}
	})
}

func (a *App) applyMetrics(ctx context.Context) error {
	listen, _, err := settings.NewStore(a.provider.GetDB()).Get(ctx, settingMetricsListen)
	if err != nil {
		return err
	}
	a.metricsMu.Lock()
	defer a.metricsMu.Unlock()
	if listen == a.metricsAddr {
		return nil
	}
	a.stopMetricsLocked(ctx)
	if listen == "" {
		a.logger.Printf("metrics: off")
		return nil
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("metrics: listen on %s: %w", listen, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", a.handleMetrics)
	a.metricsSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	a.metricsAddr = listen
	go func(srv *http.Server) {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.logger.Printf("metrics: %v", err)
		}
	}(a.metricsSrv)
	a.logger.Printf("metrics: serving /metrics on %s", listen)
	return nil
}

func (a *App) stopMetricsLocked(ctx context.Context) {
	if a.metricsSrv == nil {
		return
	}
	if err := a.metricsSrv.Shutdown(ctx); err != nil {
		a.logger.Printf("metrics: shutdown: %v", err)
	}
	a.metricsSrv, a.metricsAddr = nil, ""
}

func (a *App) handleMetrics(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	events, refused := a.metrics.snapshot()
	unparsed := events["unknown"]
	writeLabeled(&b, "ravnd_events_received_total", "Log lines received, by event class.", "counter", "class", events)
	writeMetric(&b, "ravnd_events_unparsed_total", "Log lines that ravnd did not understand.", "counter", fmt.Sprintf("ravnd_events_unparsed_total %d\n", unparsed))
	writeLabeled(&b, "ravnd_ingest_refused_total", "Requests from agents or Alloy that were refused, by reason.", "counter", "reason", refused)
	if err := a.writeAlertMetrics(r.Context(), &b); err != nil {
		a.logger.Printf("metrics: %v", err)
	}
	writeLabeled(&b, "ravnd_rules_active", "Rules in use now, by feature.", "gauge", "feature", a.activeRules())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	if _, err := io.WriteString(w, b.String()); err != nil {
		a.logger.Printf("metrics: write: %v", err)
	}
}

func (a *App) activeRules() map[string]uint64 {
	counts := map[string]uint64{}
	for _, rule := range a.detector.Rules() {
		feature := rule.Feature
		if feature == "" {
			feature = "custom"
		}
		counts[feature]++
	}
	return counts
}

func (a *App) writeAlertMetrics(ctx context.Context, b *strings.Builder) (err error) {
	rows, err := a.provider.GetDB().QueryContext(ctx,
		`SELECT rule_id, severity, COUNT(*) FROM alerts WHERE created_at >= ? GROUP BY rule_id, severity ORDER BY rule_id, severity`, a.startedAt)
	if err != nil {
		return fmt.Errorf("count alerts: %w", err)
	}
	defer closer.Join(&err, rows, "alert counts")
	var lines strings.Builder
	for rows.Next() {
		var rule, severity string
		var n int64
		if err := rows.Scan(&rule, &severity, &n); err != nil {
			return fmt.Errorf("count alerts: %w", err)
		}
		fmt.Fprintf(&lines, "ravnd_alerts_total{rule=%q,severity=%q} %d\n", rule, severity, n)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("count alerts: %w", err)
	}
	writeMetric(b, "ravnd_alerts_total", "Alerts raised since the server started, by rule and severity.", "counter", lines.String())
	var failed int64
	if err := a.provider.GetDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM alert_deliveries WHERE status = 'failed' AND updated_at >= ?`, a.startedAt).Scan(&failed); err != nil {
		return fmt.Errorf("count failed deliveries: %w", err)
	}
	writeMetric(b, "ravnd_notify_failed_total", "Alert messages that could not be delivered, since the server started.", "counter",
		fmt.Sprintf("ravnd_notify_failed_total %d\n", failed))
	return nil
}

func writeLabeled(b *strings.Builder, name, help, kind, label string, values map[string]uint64) {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var lines strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&lines, "%s{%s=%q} %d\n", name, label, k, values[k])
	}
	writeMetric(b, name, help, kind, lines.String())
}

func writeMetric(b *strings.Builder, name, help, kind, lines string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n%s", name, help, name, kind, lines)
}
