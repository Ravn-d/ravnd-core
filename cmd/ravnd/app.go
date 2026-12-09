package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v4/pgxpool"
	"gorm.io/gorm"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/config"
	"github.com/Ravn-d/ravnd-core/internal/database/models"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/pkg/license"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
	"github.com/Ravn-d/ravnd-core/pkg/telemetry"
)

type AppConfig struct {
	Port            int
	SyslogPort      int
	EnableTelemetry bool
	TelemetryDebug  bool
	Verbose         bool
	Logger          *log.Logger
	TLS             *tls.Config
}

type App struct {
	provider       *sqlite.SQLiteProvider
	config         *config.Config
	appConfig      AppConfig
	logger         *log.Logger
	httpServer     *http.Server
	licenseManager *license.Manager
	telemetrySvc   *telemetry.Service
	logRepo        *LocalLogRepository
	mu             sync.Mutex
	running        bool
}

func buildLicenseConfig(cfg *config.Config) *license.Config {
	licenseConfig := &license.Config{
		PublicKeyPath: "",
		StoragePath:   "./data/license",
		Version:       "0.1.0",
	}
	if cfg == nil {
		return licenseConfig
	}
	if cfg.License.PublicKeyPath != "" {
		licenseConfig.PublicKeyPath = cfg.License.PublicKeyPath
		licenseConfig.StoragePath = cfg.License.StoragePath
	}
	if cfg.Heartbeat.Endpoint != "" {
		licenseConfig.HeartbeatEndpoint = cfg.Heartbeat.Endpoint
	}
	licenseConfig.HeartbeatInterval = cfg.Heartbeat.IntervalSeconds
	licenseConfig.GracePeriodHours = cfg.Heartbeat.GracePeriodHours
	licenseConfig.LeaseStatePath = "./data/lease_state.enc"
	if cfg.Heartbeat.LeaseStatePath != "" {
		licenseConfig.LeaseStatePath = cfg.Heartbeat.LeaseStatePath
	}
	return licenseConfig
}

func startTelemetryService(ctx context.Context, logger *log.Logger, cfg *config.Config, appCfg AppConfig, licenseKey string) *telemetry.Service {
	telemetryCfg := telemetry.DefaultConfig()
	telemetryCfg.Enabled = true
	telemetryCfg.Debug = appCfg.TelemetryDebug
	if cfg != nil && cfg.Telemetry.Endpoint != "" {
		telemetryCfg.Endpoint = cfg.Telemetry.Endpoint
	}
	if licenseKey != "" {
		if secret, err := telemetry.DeriveHMACSecret(licenseKey); err == nil {
			telemetryCfg.HMACSecret = secret
		}
	}
	svc := telemetry.NewService(telemetryCfg)
	if err := svc.Start(ctx); err != nil {
		logger.Printf("Warning: Failed to start telemetry: %v\n", err)
	}
	return svc
}

func NewApp(ctx context.Context, provider *sqlite.SQLiteProvider, cfg *config.Config, appCfg AppConfig) (*App, error) {
	logger := appCfg.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	licenseManager, err := license.NewManager(buildLicenseConfig(cfg))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize license manager: %w", err)
	}

	licenseKey := os.Getenv("RAVND_LICENSE_KEY")
	if licenseKey != "" {
		if err := licenseManager.Activate(licenseKey); err != nil {
			logger.Printf("Warning: Failed to activate license: %v\n", err)
		}
	}

	var telemetrySvc *telemetry.Service
	if appCfg.EnableTelemetry {
		telemetrySvc = startTelemetryService(ctx, logger, cfg, appCfg, licenseKey)
	}

	return &App{
		provider:       provider,
		config:         cfg,
		appConfig:      appCfg,
		logger:         logger,
		licenseManager: licenseManager,
		telemetrySvc:   telemetrySvc,
	}, nil
}

func (a *App) Start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.running {
		return errors.New("application already running")
	}

	a.logRepo = NewLocalLogRepository(a.provider.GetGORM())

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

	a.running = true
	return nil
}

func (a *App) Stop(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.running {
		return nil
	}

	if a.licenseManager != nil {
		if err := a.licenseManager.Stop(); err != nil {
			a.logger.Printf("License heartbeat shutdown error: %v\n", err)
		}
	}

	if a.telemetrySvc != nil {
		if err := a.telemetrySvc.Stop(); err != nil {
			a.logger.Printf("Telemetry shutdown error: %v\n", err)
		}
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
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		a.writeJSON(w, `{"status":"ok"}`)
	})

	mux.HandleFunc("/api/v1/logs/search", a.handleLogSearch)
	tokens := agentauth.NewStore(a.provider.GetDB())
	mux.Handle("POST /api/v1/logs/ingest", agentauth.Require(tokens, a.logger, ingest.NewHandler(ingest.NewSQLiteStore(a.provider.GetDB()), a.logger)))
	mux.HandleFunc("/api/v1/status", a.handleStatus)
}

func (a *App) handleLogSearch(w http.ResponseWriter, _ *http.Request) {
	a.writeJSON(w, `{"results":[],"message":"search endpoint ready"}`)
}

func (a *App) handleStatus(w http.ResponseWriter, _ *http.Request) {
	stats := a.provider.Stats()

	var logCount int64
	a.provider.GetGORM().Table("log_events").Count(&logCount)

	a.writeJSON(w, fmt.Sprintf(`{"status":"running","log_count":%d,"db_connections":%d}`, logCount, stats.OpenConnections))
}

type SQLiteConnectionAdapter struct {
	provider *sqlite.SQLiteProvider
}

func (a *SQLiteConnectionAdapter) GetPool() *pgxpool.Pool {
	return nil
}

func (a *SQLiteConnectionAdapter) GetGORM() *gorm.DB {
	return a.provider.GetGORM()
}

func (a *SQLiteConnectionAdapter) Close() error {
	return nil
}

type LocalLogRepository struct {
	db *gorm.DB
}

func NewLocalLogRepository(db *gorm.DB) *LocalLogRepository {
	return &LocalLogRepository{db: db}
}

func (r *LocalLogRepository) Create(ctx context.Context, event *models.LogEvent) error {
	return r.db.WithContext(ctx).Create(event).Error
}

func (r *LocalLogRepository) CreateBatch(ctx context.Context, events []models.LogEvent) error {
	return r.db.WithContext(ctx).CreateInBatches(events, 1000).Error
}

func (r *LocalLogRepository) FindByTimeRange(ctx context.Context, start, end time.Time) ([]models.LogEvent, error) {
	var events []models.LogEvent
	err := r.db.WithContext(ctx).
		Where("timestamp BETWEEN ? AND ?", start, end).
		Order("timestamp DESC").
		Find(&events).Error
	return events, err
}

func (r *LocalLogRepository) FindBySource(ctx context.Context, source string) ([]models.LogEvent, error) {
	var events []models.LogEvent
	err := r.db.WithContext(ctx).
		Where("source = ?", source).
		Order("timestamp DESC").
		Find(&events).Error
	return events, err
}

func (r *LocalLogRepository) Count(ctx context.Context) (int64, error) {
	var count int64
	err := r.db.WithContext(ctx).Model(&models.LogEvent{}).Count(&count).Error
	return count, err
}
