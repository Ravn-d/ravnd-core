package license

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	LeaseStatusActive   = "active"
	LeaseStatusGrace    = "grace"
	LeaseStatusDegraded = "degraded"
	LeaseStatusExpired  = "expired"
	LeaseStatusRevoked  = "revoked"
)

type LeaseState struct {
	LicenseKey        string    `json:"license_key"`
	Status            string    `json:"status"`
	Tier              string    `json:"tier"`
	Features          []string  `json:"features"`
	ValidUntil        time.Time `json:"valid_until"`
	GracePeriodEnd    time.Time `json:"grace_period_end"`
	LastHeartbeat     time.Time `json:"last_heartbeat"`
	LastServerBlob    string    `json:"last_server_blob"`
	HighWaterMark     time.Time `json:"high_water_mark"`
	MonotonicCounter  int64     `json:"monotonic_counter"`
	PreviousHash      string    `json:"previous_hash"`
	DeviceFingerprint string    `json:"device_fingerprint"`
}

func (ls *LeaseState) DetermineStatus() string {
	now := time.Now()

	if ls.Status == LeaseStatusRevoked {
		return LeaseStatusRevoked
	}

	if now.Before(ls.ValidUntil) {
		return LeaseStatusActive
	}

	if now.Before(ls.GracePeriodEnd) {
		return LeaseStatusGrace
	}

	return LeaseStatusDegraded
}

type LeaseStateStore struct {
	path          string
	encryptionKey []byte
	mu            sync.Mutex
}

func NewLeaseStateStore(path, deviceFingerprint string) (*LeaseStateStore, error) {
	if path == "" {
		configDir, err := os.UserConfigDir()
		if err != nil {
			configDir = "/var/lib"
		}
		path = filepath.Join(configDir, "ravnd", "lease_state.enc")
	}

	ikm := []byte(deviceFingerprint)
	salt := []byte("ravnd-lease-state-v1")
	info := []byte("aes-256-gcm-encryption")

	hkdfReader := hkdf.New(sha256.New, ikm, salt, info)
	key := make([]byte, 32)
	if _, err := io.ReadFull(hkdfReader, key); err != nil {
		return nil, fmt.Errorf("failed to derive encryption key: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create lease state directory: %w", err)
	}

	return &LeaseStateStore{
		path:          path,
		encryptionKey: key,
	}, nil
}

func (s *LeaseStateStore) Save(state *LeaseState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	state.MonotonicCounter++
	state.HighWaterMark = time.Now()
	state.PreviousHash = s.computeHash(state)

	plaintext, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("failed to marshal lease state: %w", err)
	}

	ciphertext, err := s.encrypt(plaintext, state.MonotonicCounter)
	if err != nil {
		return fmt.Errorf("failed to encrypt lease state: %w", err)
	}

	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, ciphertext, 0600); err != nil {
		return fmt.Errorf("failed to write temp lease state: %w", err)
	}

	if err := os.Rename(tmpPath, s.path); err != nil {
		renameErr := fmt.Errorf("failed to rename lease state file: %w", err)
		if rmErr := os.Remove(tmpPath); rmErr != nil {
			return errors.Join(renameErr, fmt.Errorf("remove temp lease state: %w", rmErr))
		}
		return renameErr
	}

	return nil
}

func (s *LeaseStateStore) Load() (*LeaseState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	ciphertext, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read lease state: %w", err)
	}

	plaintext, err := s.decrypt(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt lease state (device fingerprint may have changed): %w", err)
	}

	var state LeaseState
	if err := json.Unmarshal(plaintext, &state); err != nil {
		return nil, fmt.Errorf("failed to unmarshal lease state: %w", err)
	}

	expectedHash := s.computeHash(&state)
	if state.PreviousHash != expectedHash {
		return nil, fmt.Errorf("lease state integrity check failed: hash chain broken")
	}

	now := time.Now()
	if now.Before(state.HighWaterMark.Add(-ClockTolerance)) {
		return nil, fmt.Errorf("clock rollback detected in lease state: current time %v, high-water mark %v",
			now.Format(time.RFC3339), state.HighWaterMark.Format(time.RFC3339))
	}

	state.Status = state.DetermineStatus()

	return &state, nil
}

func (s *LeaseStateStore) Exists() bool {
	_, err := os.Stat(s.path)
	return err == nil
}

func (s *LeaseStateStore) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.path); err != nil {
		return fmt.Errorf("delete lease state: %w", err)
	}
	return nil
}

func (s *LeaseStateStore) encrypt(plaintext []byte, counter int64) ([]byte, error) {
	gcm, err := newGCM(s.encryptionKey)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	binary.BigEndian.PutUint64(nonce[gcm.NonceSize()-8:], uint64(counter))

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (s *LeaseStateStore) decrypt(ciphertext []byte) ([]byte, error) {
	gcm, err := newGCM(s.encryptionKey)
	if err != nil {
		return nil, err
	}
	return openGCM(gcm, ciphertext)
}

func (s *LeaseStateStore) computeHash(state *LeaseState) string {
	content := fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s",
		state.MonotonicCounter,
		state.LicenseKey,
		state.Status,
		state.Tier,
		state.ValidUntil.Format(time.RFC3339Nano),
		state.GracePeriodEnd.Format(time.RFC3339Nano),
		state.DeviceFingerprint,
	)
	hash := sha256.Sum256([]byte(content))
	return hex.EncodeToString(hash[:])
}
