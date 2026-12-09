package license

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/google/uuid"
)

type HeartbeatRequest struct {
	LicenseKey        string    `json:"license_key"`
	DeviceFingerprint string    `json:"device_fingerprint"`
	Version           string    `json:"version"`
	Uptime            int64     `json:"uptime_seconds"`
	Nonce             string    `json:"nonce"`
	Timestamp         time.Time `json:"timestamp"`
}

type HeartbeatResponse struct {
	Status          string    `json:"status"`
	ValidUntil      time.Time `json:"valid_until"`
	GracePeriodEnd  time.Time `json:"grace_period_end"`
	Tier            string    `json:"tier"`
	Features        []string  `json:"features"`
	Nonce           string    `json:"nonce"`
	ServerTimestamp time.Time `json:"server_timestamp"`
	Signature       string    `json:"signature"`
	PQCSignature    string    `json:"pqc_signature,omitempty"`
}

func (r *HeartbeatResponse) SignableBytes() ([]byte, error) {
	signable := struct {
		Status          string    `json:"status"`
		ValidUntil      time.Time `json:"valid_until"`
		GracePeriodEnd  time.Time `json:"grace_period_end"`
		Tier            string    `json:"tier"`
		Features        []string  `json:"features"`
		Nonce           string    `json:"nonce"`
		ServerTimestamp time.Time `json:"server_timestamp"`
	}{
		Status:          r.Status,
		ValidUntil:      r.ValidUntil,
		GracePeriodEnd:  r.GracePeriodEnd,
		Tier:            r.Tier,
		Features:        r.Features,
		Nonce:           r.Nonce,
		ServerTimestamp: r.ServerTimestamp,
	}
	data, err := json.Marshal(signable)
	if err != nil {
		return nil, fmt.Errorf("encode signable heartbeat response: %w", err)
	}
	return data, nil
}

type HeartbeatConfig struct {
	Endpoint          string
	Interval          time.Duration
	GracePeriod       time.Duration
	LicenseKey        string
	DeviceFingerprint string
	Version           string
	PublicKey         ed25519.PublicKey
	PQCPublicKey      *mode3.PublicKey
	LeaseStatePath    string
	TLSPinSHA256      string
}

type HeartbeatService struct {
	config     HeartbeatConfig
	signer     *RequestSigner
	leaseStore *LeaseStateStore
	clockGuard *ClockGuard
	client     *http.Client
	startTime  time.Time

	mu           sync.RWMutex
	currentLease *LeaseState
	running      bool
	stopCh       chan struct{}
	wg           sync.WaitGroup

	consecutiveFailures int
}

func newPinnedHTTPClient(pinHash string) *http.Client {
	if pinHash == "" {
		return &http.Client{Timeout: 30 * time.Second}
	}

	expectedPin, err := hex.DecodeString(pinHash)
	if err != nil {
		log.Printf("[LICENSE] invalid TLS pin hash, falling back to normal TLS: %v", err)
		return &http.Client{Timeout: 30 * time.Second}
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			VerifyConnection: func(cs tls.ConnectionState) error {
				for _, cert := range cs.PeerCertificates {
					spkiHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
					if hmac.Equal(spkiHash[:], expectedPin) {
						return nil
					}
				}
				return errors.New("TLS certificate pin verification failed: no certificate matched the expected SPKI hash")
			},
		},
	}

	return &http.Client{Timeout: 30 * time.Second, Transport: transport}
}

func NewHeartbeatService(
	config HeartbeatConfig,
	leaseStore *LeaseStateStore,
	clockGuard *ClockGuard,
) (*HeartbeatService, error) {

	signer, err := NewRequestSigner(config.LicenseKey, config.DeviceFingerprint)
	if err != nil {
		return nil, fmt.Errorf("failed to create request signer: %w", err)
	}

	return &HeartbeatService{
		config:     config,
		signer:     signer,
		leaseStore: leaseStore,
		clockGuard: clockGuard,
		client:     newPinnedHTTPClient(config.TLSPinSHA256),
		startTime:  time.Now(),
		stopCh:     make(chan struct{}),
	}, nil
}

func (h *HeartbeatService) Start(ctx context.Context) error {
	h.mu.Lock()
	if h.running {
		h.mu.Unlock()
		return fmt.Errorf("heartbeat service already running")
	}
	h.running = true
	h.mu.Unlock()

	state, err := h.leaseStore.Load()
	if err != nil {
		log.Printf("[LICENSE] Warning: failed to load lease state: %v (starting fresh)", err)
	}

	if state != nil {
		h.mu.Lock()
		h.currentLease = state
		h.clockGuard.SetHighWaterMark(state.HighWaterMark)
		h.mu.Unlock()
		log.Printf("[LICENSE] Loaded persisted lease state: status=%s tier=%s valid_until=%s",
			state.Status, state.Tier, state.ValidUntil.Format(time.RFC3339))
	} else {
		h.mu.Lock()
		h.currentLease = &LeaseState{
			LicenseKey:        h.config.LicenseKey,
			Status:            LeaseStatusActive,
			Tier:              "",
			Features:          nil,
			ValidUntil:        time.Now().Add(h.config.GracePeriod),
			GracePeriodEnd:    time.Now().Add(h.config.GracePeriod),
			LastHeartbeat:     time.Time{},
			DeviceFingerprint: h.config.DeviceFingerprint,
		}
		h.mu.Unlock()
	}

	h.wg.Add(1)
	go h.heartbeatLoop(ctx)

	return nil
}

func (h *HeartbeatService) Stop() error {
	h.mu.Lock()
	if !h.running {
		h.mu.Unlock()
		return nil
	}
	h.running = false
	h.mu.Unlock()

	close(h.stopCh)
	h.wg.Wait()

	return nil
}

func (h *HeartbeatService) GetCurrentState() LeaseState {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.currentLease == nil {
		return LeaseState{Status: LeaseStatusDegraded}
	}

	state := *h.currentLease
	state.Status = state.DetermineStatus()
	return state
}

func (h *HeartbeatService) heartbeatLoop(ctx context.Context) {
	defer h.wg.Done()

	h.sendHeartbeat(ctx)

	ticker := time.NewTicker(h.config.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.sendHeartbeat(ctx)
		}
	}
}

func (h *HeartbeatService) sendHeartbeat(ctx context.Context) {
	if err := h.clockGuard.Check(); err != nil {
		log.Printf("[LICENSE] Clock integrity check failed: %v", err)
		h.transitionToDegraded("clock rollback detected")
		return
	}

	nonce := uuid.New().String()
	request := HeartbeatRequest{
		LicenseKey:        h.config.LicenseKey,
		DeviceFingerprint: h.config.DeviceFingerprint,
		Version:           h.config.Version,
		Uptime:            int64(time.Since(h.startTime).Seconds()),
		Nonce:             nonce,
		Timestamp:         time.Now().UTC(),
	}

	body, err := json.Marshal(request)
	if err != nil {
		log.Printf("[LICENSE] Failed to marshal heartbeat request: %v", err)
		h.handleFailure()
		return
	}

	req, err := http.NewRequestWithContext(ctx, "POST", h.config.Endpoint, bytes.NewReader(body))
	if err != nil {
		log.Printf("[LICENSE] Failed to create heartbeat request: %v", err)
		h.handleFailure()
		return
	}

	req.Header.Set("Content-Type", "application/json")
	if err := h.signer.SignRequest(req, body, nonce); err != nil {
		log.Printf("[LICENSE] Failed to sign heartbeat request: %v", err)
		h.handleFailure()
		return
	}

	resp, err := h.client.Do(req)
	if err != nil {
		log.Printf("[LICENSE] Heartbeat request failed: %v", err)
		h.handleFailure()
		return
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			log.Printf("[LICENSE] Failed to close heartbeat response body: %v", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		log.Printf("[LICENSE] Heartbeat server returned status %d", resp.StatusCode)
		h.handleFailure()
		return
	}

	var response HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		log.Printf("[LICENSE] Failed to decode heartbeat response: %v", err)
		h.handleFailure()
		return
	}

	if response.Nonce != nonce {
		log.Printf("[LICENSE] Heartbeat response nonce mismatch")
		h.handleFailure()
		return
	}

	if err := h.verifyResponseSignature(&response); err != nil {
		log.Printf("[LICENSE] Heartbeat response signature verification failed: %v", err)
		h.handleFailure()
		return
	}

	h.handleSuccess(&response)
}

func (h *HeartbeatService) verifyResponseSignature(response *HeartbeatResponse) error {
	if len(h.config.PublicKey) == 0 {
		return fmt.Errorf("no public key configured for response verification")
	}

	signableData, err := response.SignableBytes()
	if err != nil {
		return fmt.Errorf("failed to marshal response for verification: %w", err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(response.Signature)
	if err != nil {
		return fmt.Errorf("failed to decode response signature: %w", err)
	}

	if !ed25519.Verify(h.config.PublicKey, signableData, sigBytes) {
		return fmt.Errorf("Ed25519 signature verification failed")
	}

	if response.PQCSignature != "" && h.config.PQCPublicKey != nil {
		pqcSigBytes, err := base64.StdEncoding.DecodeString(response.PQCSignature)
		if err != nil {
			return fmt.Errorf("failed to decode PQC response signature: %w", err)
		}
		if !mode3.Verify(h.config.PQCPublicKey, signableData, pqcSigBytes) {
			return fmt.Errorf("ML-DSA-65 response signature verification failed")
		}
	}

	return nil
}

func (h *HeartbeatService) handleSuccess(response *HeartbeatResponse) {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.consecutiveFailures = 0

	serverBlob, err := json.Marshal(response)
	if err != nil {
		log.Printf("[LICENSE] Failed to encode heartbeat response for lease state: %v", err)
	}

	h.currentLease = &LeaseState{
		LicenseKey:        h.config.LicenseKey,
		Status:            response.Status,
		Tier:              response.Tier,
		Features:          response.Features,
		ValidUntil:        response.ValidUntil,
		GracePeriodEnd:    response.GracePeriodEnd,
		LastHeartbeat:     time.Now(),
		LastServerBlob:    string(serverBlob),
		HighWaterMark:     time.Now(),
		DeviceFingerprint: h.config.DeviceFingerprint,
	}

	existing, err := h.leaseStore.Load()
	if err != nil {
		log.Printf("[LICENSE] Could not load previous lease state, starting a new chain: %v", err)
	}
	if existing != nil {
		h.currentLease.MonotonicCounter = existing.MonotonicCounter
		h.currentLease.PreviousHash = existing.PreviousHash
	}

	if err := h.leaseStore.Save(h.currentLease); err != nil {
		log.Printf("[LICENSE] Warning: failed to persist lease state: %v", err)
	}

	h.clockGuard.Update()

	if response.Status == LeaseStatusActive {
		log.Printf("[LICENSE] Heartbeat OK: tier=%s valid_until=%s",
			response.Tier, response.ValidUntil.Format(time.RFC3339))
	} else {
		log.Printf("[LICENSE] Heartbeat response: status=%s tier=%s", response.Status, response.Tier)
	}
}

func (h *HeartbeatService) handleFailure() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.consecutiveFailures++

	if h.currentLease == nil {
		return
	}

	h.currentLease.Status = h.currentLease.DetermineStatus()

	switch h.currentLease.Status {
	case LeaseStatusActive:
		log.Printf("[LICENSE] Heartbeat failed (%d consecutive), still within valid period",
			h.consecutiveFailures)
	case LeaseStatusGrace:
		remaining := time.Until(h.currentLease.GracePeriodEnd)
		log.Printf("[LICENSE] WARNING: License expired, in grace period. %v remaining. "+
			"Heartbeat failures: %d", remaining.Round(time.Minute), h.consecutiveFailures)
	case LeaseStatusDegraded:
		log.Printf("[LICENSE] License degraded to starter tier. Heartbeat failures: %d. "+
			"Features restricted until connection to license server is restored.",
			h.consecutiveFailures)
	}
}

func (h *HeartbeatService) transitionToDegraded(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if h.currentLease == nil {
		return
	}

	h.currentLease.Status = LeaseStatusDegraded
	log.Printf("[LICENSE] Forced degradation: %s", reason)

	if err := h.leaseStore.Save(h.currentLease); err != nil {
		log.Printf("[LICENSE] Warning: failed to persist degraded state: %v", err)
	}
}
