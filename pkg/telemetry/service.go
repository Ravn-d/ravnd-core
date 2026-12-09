package telemetry

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/hkdf"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

type Config struct {
	Endpoint          string
	AggregateInterval time.Duration
	Enabled           bool
	Debug             bool
	UUID              string
	Version           string
	HMACSecret        []byte
	DebugLog          *log.Logger
}

func DefaultConfig() Config {
	instanceID := os.Getenv("RAVND_UUID")
	if instanceID == "" {
		instanceID = uuid.New().String()
	}

	return Config{
		Endpoint:          "https://telemetry.ravnd.ai/v1/collect",
		AggregateInterval: 1 * time.Hour,
		Enabled:           false,
		Debug:             false,
		UUID:              instanceID,
		Version:           "0.1.0",
		DebugLog:          log.New(os.Stdout, "", 0),
	}
}

type Service struct {
	config    Config
	filter    *Filter
	client    *http.Client
	startTime time.Time
	mu        sync.RWMutex
	running   bool
	stopCh    chan struct{}
	wg        sync.WaitGroup

	queryCount int64
	queryMu    sync.Mutex
}

func NewService(cfg Config) *Service {
	return &Service{
		config:    cfg,
		filter:    NewFilter(),
		client:    &http.Client{Timeout: 30 * time.Second},
		startTime: time.Now(),
		stopCh:    make(chan struct{}),
	}
}

func (s *Service) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("service already running")
	}
	s.running = true
	s.mu.Unlock()

	if !s.config.Enabled {
		return nil
	}

	s.wg.Add(1)
	go s.aggregateLoop(ctx)

	return nil
}

func (s *Service) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.mu.Unlock()

	close(s.stopCh)
	s.wg.Wait()

	return nil
}

func (s *Service) IncrementQueryCount() {
	s.queryMu.Lock()
	s.queryCount++
	s.queryMu.Unlock()
}

func (s *Service) aggregateLoop(ctx context.Context) {
	defer s.wg.Done()

	ticker := time.NewTicker(s.config.AggregateInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.sendAggregate(ctx)
		}
	}
}

func (s *Service) sendAggregate(ctx context.Context) {
	s.queryMu.Lock()
	queryCount := s.queryCount
	s.queryCount = 0
	s.queryMu.Unlock()

	payload := AggregatePayload{
		UUID:         s.config.UUID,
		QueryCount1h: queryCount,
		Timestamp:    time.Now().UTC(),
	}

	s.send(ctx, PayloadTypeAggregate, payload)
}

func (s *Service) SendThreat(ctx context.Context, signatureID, severity string, count int) {
	if !s.config.Enabled {
		return
	}

	payload := ThreatPayload{
		UUID:                 s.config.UUID,
		SignatureIDTriggered: signatureID,
		Severity:             severity,
		Count:                count,
		Timestamp:            time.Now().UTC(),
	}

	s.send(ctx, PayloadTypeThreat, payload)
}

func (s *Service) send(ctx context.Context, payloadType string, payload interface{}) {
	if err := s.deliver(ctx, payloadType, payload); err != nil {
		s.debugf("[TELEMETRY] %v", err)
	}
}

func (s *Service) deliver(ctx context.Context, payloadType string, payload interface{}) (err error) {
	if err := s.filter.Validate(payload); err != nil {
		return fmt.Errorf("blocked payload: %w", err)
	}

	sanitized, err := s.filter.Sanitize(payload)
	if err != nil {
		return fmt.Errorf("sanitize payload: %w", err)
	}

	envelope := NewEnvelope(payloadType, sanitized)

	if s.config.Debug {
		data, err := json.MarshalIndent(envelope, "", "  ")
		if err != nil {
			return fmt.Errorf("encode payload: %w", err)
		}
		s.debugf("[TELEMETRY] Would send:\n%s", data)
		return nil
	}

	req, err := s.newRequest(ctx, envelope)
	if err != nil {
		return err
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("post telemetry: %w", err)
	}
	defer closer.Join(&err, resp.Body, "telemetry response body")

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("telemetry endpoint returned %s", resp.Status)
	}
	return nil
}

func (s *Service) newRequest(ctx context.Context, envelope *Envelope) (*http.Request, error) {
	data, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("encode payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.config.Endpoint, bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("create telemetry request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Ravnd-UUID", s.config.UUID)
	req.Header.Set("X-Ravnd-Version", s.config.Version)

	if len(s.config.HMACSecret) > 0 {
		s.signRequest(req, data, uuid.New().String(), time.Now().UTC())
	}
	return req, nil
}

func (s *Service) debugf(format string, args ...any) {
	if s.config.Debug && s.config.DebugLog != nil {
		s.config.DebugLog.Printf(format, args...)
	}
}

func (s *Service) signRequest(req *http.Request, body []byte, nonce string, timestamp time.Time) {
	bodyHash := sha256.Sum256(body)
	message := fmt.Sprintf("%s.%d.%s", nonce, timestamp.Unix(), hex.EncodeToString(bodyHash[:]))

	mac := hmac.New(sha256.New, s.config.HMACSecret)
	mac.Write([]byte(message))
	sig := hex.EncodeToString(mac.Sum(nil))

	req.Header.Set("X-Ravnd-HMAC", sig)
	req.Header.Set("X-Ravnd-Nonce", nonce)
	req.Header.Set("X-Ravnd-Timestamp", strconv.FormatInt(timestamp.Unix(), 10))
}

func DeriveHMACSecret(licenseKey string) ([]byte, error) {
	ikm := []byte(licenseKey)
	salt := []byte("ravnd-telemetry-v1")
	info := []byte("telemetry-hmac-auth")

	hkdfReader := hkdf.New(sha256.New, ikm, salt, info)
	secret := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, secret); err != nil {
		return nil, fmt.Errorf("failed to derive telemetry HMAC secret: %w", err)
	}

	return secret, nil
}

func (s *Service) IsEnabled() bool {
	return s.config.Enabled
}

func (s *Service) GetUUID() string {
	return s.config.UUID
}

func (s *Service) GetUptime() time.Duration {
	return time.Since(s.startTime)
}
