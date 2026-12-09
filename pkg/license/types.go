package license

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var (
	ErrLicenseLimitExceeded = errors.New("license limit exceeded")
	ErrFeatureNotLicensed   = errors.New("feature not licensed")
	ErrLicenseExpired       = errors.New("license has expired")
	ErrInvalidLicense       = errors.New("invalid license")
)

type License struct {
	Key           string    `json:"key"`
	Type          string    `json:"type"`
	Customer      string    `json:"customer"`
	Email         string    `json:"email"`
	IssuedAt      time.Time `json:"issued_at"`
	ValidUntil    time.Time `json:"valid_until"`
	Features      []string  `json:"features"`
	DeviceLimit   int       `json:"device_limit"`
	Devices       []*Device `json:"devices"`
	Signature     string    `json:"signature,omitempty"`
	PQCSignature  string    `json:"pqc_signature,omitempty"`
	EncryptedKey  string    `json:"encrypted_key,omitempty"`
	EncryptedData string    `json:"encrypted_data,omitempty"`
	CryptoVersion int       `json:"crypto_version,omitempty"`
}

type Device struct {
	Fingerprint string      `json:"fingerprint"`
	Info        *DeviceInfo `json:"info"`
	Status      string      `json:"status"`
	LastSeen    time.Time   `json:"last_seen"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

type DeviceInfo struct {
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	OSInfo   map[string]string `json:"os_info"`
	Hardware map[string]string `json:"hardware"`
}

type ValidationResult struct {
	Valid       bool      `json:"valid"`
	ValidUntil  time.Time `json:"valid_until"`
	Features    []string  `json:"features"`
	DeviceLimit int       `json:"device_limit"`
	Error       string    `json:"error,omitempty"`
}

func (vr *ValidationResult) HasFeature(feature string) bool {
	for _, f := range vr.Features {
		if f == feature {
			return true
		}
	}
	return false
}

type Config struct {
	PublicKeyPath     string `json:"public_key_path"`
	PQCPublicKeyPath  string `json:"pqc_public_key_path"`
	StoragePath       string `json:"storage_path"`
	HeartbeatEndpoint string `json:"heartbeat_endpoint"`
	HeartbeatInterval int    `json:"heartbeat_interval"`
	GracePeriodHours  int    `json:"grace_period_hours"`
	LeaseStatePath    string `json:"lease_state_path"`
	Version           string `json:"version"`
	TLSPinSHA256      string `json:"tls_pin_sha256"`
}

type SignableData struct {
	Key         string    `json:"key"`
	Type        string    `json:"type"`
	Customer    string    `json:"customer"`
	Email       string    `json:"email"`
	IssuedAt    time.Time `json:"issued_at"`
	ValidUntil  time.Time `json:"valid_until"`
	Features    []string  `json:"features"`
	DeviceLimit int       `json:"device_limit"`
}

type LicenseInfo struct {
	Key         string    `json:"key"`
	Type        string    `json:"type"`
	ValidUntil  time.Time `json:"valid_until"`
	Features    []string  `json:"features"`
	DeviceLimit int       `json:"device_limit"`
	DeviceCount int       `json:"device_count"`
	Status      string    `json:"status"`
}

func (l *License) toSignable() SignableData {
	return SignableData{
		Key:         l.Key,
		Type:        l.Type,
		Customer:    l.Customer,
		Email:       l.Email,
		IssuedAt:    l.IssuedAt,
		ValidUntil:  l.ValidUntil,
		Features:    l.Features,
		DeviceLimit: l.DeviceLimit,
	}
}

func (l *License) toBytes() ([]byte, error) {
	data, err := json.Marshal(l)
	if err != nil {
		return nil, fmt.Errorf("encode license: %w", err)
	}
	return data, nil
}

func (l *License) fromBytes(data []byte) error {
	if err := json.Unmarshal(data, l); err != nil {
		return fmt.Errorf("decode license: %w", err)
	}
	return nil
}

func (l *License) HasFeature(feature string) bool {
	for _, f := range l.Features {
		if f == feature {
			return true
		}
	}
	return false
}

func (l *License) IsExpired() bool {
	return time.Now().After(l.ValidUntil)
}

func (l *License) DaysUntilExpiration() int {
	return int(time.Until(l.ValidUntil).Hours() / 24)
}

func (l *License) ToInfo() *LicenseInfo {
	return &LicenseInfo{
		Key:         l.Key,
		Type:        l.Type,
		ValidUntil:  l.ValidUntil,
		Features:    l.Features,
		DeviceLimit: l.DeviceLimit,
		DeviceCount: len(l.Devices),
		Status:      l.getStatus(),
	}
}

func (l *License) getStatus() string {
	if l.IsExpired() {
		return "expired"
	}
	if l.DaysUntilExpiration() <= 30 {
		return "expiring_soon"
	}
	return "active"
}

const (
	LicenseTypeStarter      = "starter"
	LicenseTypeProfessional = "professional"
	LicenseTypeEnterprise   = "enterprise"

	FeatureBasicLogging   = "basic_logging"
	FeatureAdvancedSearch = "advanced_search"
	FeatureAlerts         = "alerts"
	FeatureRetention      = "retention"
	FeatureCustomization  = "customization"
	FeatureAPI            = "api_access"
	FeatureAnalytics      = "analytics"
	FeatureReporting      = "reporting"
	FeatureIntegrations   = "integrations"
	FeatureSSOAuth        = "sso_auth"
)
