package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/internal/periodic"
	"github.com/Ravn-d/ravnd-core/internal/retention"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const (
	defaultNotifyEvery    = 5 * time.Second
	defaultRetentionEvery = time.Hour
)

type AppConfig struct {
	Port           int
	Logger         *log.Logger
	TLS            *tls.Config
	Rules          []detect.Rule
	NotifyEvery    time.Duration
	RetentionEvery time.Duration
}

type App struct {
	provider   *sqlite.SQLiteProvider
	appConfig  AppConfig
	logger     *log.Logger
	httpServer *http.Server
	stopJobs   context.CancelFunc
	jobsDone   sync.WaitGroup
	mu         sync.Mutex
	running    bool
}

func NewApp(provider *sqlite.SQLiteProvider, appCfg AppConfig) *App {
	logger := appCfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &App{provider: provider, appConfig: appCfg, logger: logger}
}

func (a *App) Start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.running {
		return errors.New("application already running")
	}

	mux := http.NewServeMux()
	a.setupRoutes(mux)

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", a.appConfig.Port))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", a.appConfig.Port, err)
	}
	if a.appConfig.TLS != nil {
		listener = tls.NewListener(listener, a.appConfig.TLS)
	}

	a.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := a.httpServer.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.logger.Printf("HTTP server error: %v\n", err)
		}
	}()

	a.startJobs(ctx)
	a.running = true
	return nil
}

func orDefault(given, fallback time.Duration) time.Duration {
	if given <= 0 {
		return fallback
	}
	return given
}

func (a *App) jobs() []periodic.Job {
	dispatcher := notify.NewDispatcher(a.provider.GetDB(), a.logger)
	keeper := retention.NewStore(a.provider.GetDB())
	return []periodic.Job{
		{
			Name: "notify", Every: orDefault(a.appConfig.NotifyEvery, defaultNotifyEvery),
			Logger: a.logger, Do: dispatcher.Tick,
		},
		{
			Name: "retention", Every: orDefault(a.appConfig.RetentionEvery, defaultRetentionEvery), RunAtStart: true,
			Logger: a.logger, Do: func(ctx context.Context) error { return a.deleteOldLogs(ctx, keeper) },
		},
	}
}

func (a *App) deleteOldLogs(ctx context.Context, keeper *retention.Store) error {
	result, err := keeper.Prune(ctx)
	if result.Deleted > 0 {
		a.logger.Printf("retention: deleted %d logs stored before %s (logs are kept for %s)",
			result.Deleted, result.Cutoff.Format(time.RFC3339), result.Policy)
	}
	return err
}

func (a *App) startJobs(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	a.stopJobs = cancel
	for _, job := range a.jobs() {
		a.jobsDone.Go(func() { periodic.Run(runCtx, job) })
	}
}

func (a *App) Stop(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.running {
		return nil
	}

	if a.stopJobs != nil {
		a.stopJobs()
		a.jobsDone.Wait()
	}

	if a.httpServer != nil {
		if err := a.httpServer.Shutdown(ctx); err != nil {
			a.logger.Printf("HTTP server shutdown error: %v\n", err)
		}
	}

	if err := a.provider.Checkpoint(ctx); err != nil {
		a.logger.Printf("Database checkpoint error: %v\n", err)
	}

	a.running = false
	return nil
}

func (a *App) writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, body); err != nil {
		a.logger.Printf("HTTP response write error: %v\n", err)
	}
}

func (a *App) setupRoutes(mux *http.ServeMux) {
	mux.Handle("POST /api/v1/agents/enroll", agentauth.NewEnrollHandler(agentauth.NewStore(a.provider.GetDB()), a.logger))
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		a.writeJSON(w, `{"status":"ok"}`)
	})

	tokens := agentauth.NewStore(a.provider.GetDB())
	store := ingest.NewSQLiteStore(a.provider.GetDB()).WithDetector(detect.NewDetector(a.appConfig.Rules))
	mux.Handle("POST /api/v1/logs/ingest", agentauth.Require(tokens, a.logger, ingest.NewHandler(store, a.logger)))
	mux.Handle("GET /api/v1/status", agentauth.Require(tokens, a.logger, http.HandlerFunc(a.handleStatus)))
}

func (a *App) handleStatus(w http.ResponseWriter, r *http.Request) {
	stats := a.provider.Stats()

	var logCount int64
	a.provider.GetGORM().Table("log_events").Count(&logCount)

	agentID, _ := agentauth.AgentID(r.Context())
	var agentEvents int64
	if err := a.provider.GetDB().QueryRowContext(r.Context(),
		`SELECT COUNT(*) FROM log_events WHERE agent_id = ?`, agentID).Scan(&agentEvents); err != nil {
		a.logger.Printf("status: count agent events: %v", err)
		http.Error(w, `{"error":"status failed"}`, http.StatusInternalServerError)
		return
	}
	body, err := json.Marshal(map[string]any{
		"status": "running", "log_count": logCount, "db_connections": stats.OpenConnections,
		"agent_id": agentID, "agent_events": agentEvents,
	})
	if err != nil {
		a.logger.Printf("status: encode: %v", err)
		http.Error(w, `{"error":"status failed"}`, http.StatusInternalServerError)
		return
	}
	a.writeJSON(w, string(body))
}
