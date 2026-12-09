package license

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Ravn-d/ravnd-core/pkg/constants"
)

type Manager struct {
	validator     *Validator
	store         *Storage
	deviceMgr     *DeviceManager
	heartbeat     *HeartbeatService
	leaseStore    *LeaseStateStore
	clockGuard    *ClockGuard
	mu            sync.RWMutex
	cache         map[string]*License
	config        *Config
	activeLicense string
}

func NewManager(config *Config) (*Manager, error) {
	var validator *Validator
	var err error
	if config.PQCPublicKeyPath != "" {
		validator, err = NewValidatorWithPQC(config.PublicKeyPath, config.PQCPublicKeyPath)
	} else {
		validator, err = NewValidator(config.PublicKeyPath)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create license validator: %w", err)
	}

	store, err := NewStorage(config.StoragePath)
	if err != nil {
		return nil, fmt.Errorf("failed to create license storage: %w", err)
	}

	deviceMgr, err := NewDeviceManager()
	if err != nil {
		return nil, fmt.Errorf("failed to create device manager: %w", err)
	}

	return &Manager{
		validator:  validator,
		store:      store,
		deviceMgr:  deviceMgr,
		clockGuard: NewClockGuard(time.Now()),
		cache:      make(map[string]*License),
		config:     config,
	}, nil
}

func (m *Manager) ValidateLicense(licenseKey string) (*ValidationResult, error) {
	m.mu.RLock()
	license, exists := m.cache[licenseKey]
	m.mu.RUnlock()

	if !exists {
		var err error
		license, err = m.store.Get(licenseKey)
		if err != nil {
			return nil, fmt.Errorf("failed to retrieve license: %w", err)
		}

		m.mu.Lock()
		m.cache[licenseKey] = license
		m.mu.Unlock()
	}

	result, err := m.validator.Validate(license)
	if err != nil {
		return nil, fmt.Errorf("failed to validate license: %w", err)
	}

	return result, nil
}

func (m *Manager) RegisterDevice(licenseKey string, deviceInfo *DeviceInfo) error {
	if err := m.deviceMgr.Register(licenseKey, deviceInfo); err != nil {
		return fmt.Errorf("failed to register device: %w", err)
	}
	return nil
}

func (m *Manager) CheckFeatureAccess(licenseKey string, feature string) (bool, error) {
	result, err := m.ValidateLicense(licenseKey)
	if err != nil {
		return false, err
	}

	return result.HasFeature(feature), nil
}

func (m *Manager) GetLicenseInfo(licenseKey string) (*LicenseInfo, error) {
	license, err := m.store.Get(licenseKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve license: %w", err)
	}

	return &LicenseInfo{
		Key:         licenseKey,
		Type:        license.Type,
		ValidUntil:  license.ValidUntil,
		Features:    license.Features,
		DeviceLimit: license.DeviceLimit,
	}, nil
}

func (m *Manager) ValidateFeature(feature string) error {
	if err := m.clockGuard.Check(); err != nil {
		return fmt.Errorf("clock integrity check failed: %w", err)
	}

	state := m.getCurrentLeaseState()

	switch state.Status {
	case LeaseStatusExpired, LeaseStatusRevoked:
		return ErrLicenseExpired
	case LeaseStatusDegraded:
		if !isStarterFeature(feature) {
			return ErrFeatureNotLicensed
		}
		return nil
	case LeaseStatusGrace:
		if !contains(state.Features, feature) {
			return ErrFeatureNotLicensed
		}
		return nil
	default:
		if len(state.Features) == 0 {
			return m.validateFeatureFromLocalLicense(feature)
		}
		if !contains(state.Features, feature) {
			return ErrFeatureNotLicensed
		}
		return nil
	}
}

func (m *Manager) GetLicenseTier() (string, error) {
	state := m.getCurrentLeaseState()

	switch state.Status {
	case LeaseStatusExpired, LeaseStatusRevoked:
		return "", ErrLicenseExpired
	case LeaseStatusDegraded:
		return constants.LicenseTierStandard, nil
	default:
		if state.Tier != "" {
			return state.Tier, nil
		}
		return m.getTierFromLocalLicense()
	}
}

func (m *Manager) GetInfo() (*LicenseInfo, error) {
	m.mu.RLock()
	licenseKey := m.activeLicense
	m.mu.RUnlock()

	if licenseKey == "" {
		return nil, fmt.Errorf("no active license")
	}

	license, err := m.store.Get(licenseKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve license: %w", err)
	}

	state := m.getCurrentLeaseState()
	info := license.ToInfo()

	if state.Status != "" {
		info.Status = state.Status
	}

	return info, nil
}

type LicenseUsage struct {
	CurrentDevices int      `json:"current_devices"`
	MaxDevices     int      `json:"max_devices"`
	UsedFeatures   []string `json:"used_features"`
	DataVolume     int64    `json:"data_volume_gb"`
}

func (m *Manager) GetUsage() (*LicenseUsage, error) {
	m.mu.RLock()
	licenseKey := m.activeLicense
	m.mu.RUnlock()

	if licenseKey == "" {
		return nil, fmt.Errorf("no active license")
	}

	license, err := m.store.Get(licenseKey)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve license: %w", err)
	}

	state := m.getCurrentLeaseState()
	features := state.Features
	if len(features) == 0 {
		features = license.Features
	}

	return &LicenseUsage{
		CurrentDevices: len(license.Devices),
		MaxDevices:     license.DeviceLimit,
		UsedFeatures:   features,
	}, nil
}

type LicenseStatus struct {
	Status       string   `json:"status"`
	Valid        bool     `json:"valid"`
	DaysToExpiry int      `json:"days_to_expiry"`
	Warnings     []string `json:"warnings,omitempty"`
}

func (m *Manager) GetStatus() (*LicenseStatus, error) {
	state := m.getCurrentLeaseState()

	var warnings []string
	valid := true

	switch state.Status {
	case LeaseStatusGrace:
		remaining := time.Until(state.GracePeriodEnd)
		warnings = append(warnings, fmt.Sprintf(
			"License expired. Grace period ends in %v. Please renew.",
			remaining.Round(time.Minute)))
	case LeaseStatusDegraded:
		warnings = append(warnings, "License degraded. Features restricted to starter tier. Please renew or restore connectivity.")
		valid = false
	case LeaseStatusExpired, LeaseStatusRevoked:
		warnings = append(warnings, "License expired or revoked. Please contact support.")
		valid = false
	}

	daysToExpiry := int(time.Until(state.ValidUntil).Hours() / 24)
	if daysToExpiry < 0 {
		daysToExpiry = 0
	}

	if daysToExpiry <= 30 && state.Status == LeaseStatusActive {
		warnings = append(warnings, fmt.Sprintf("License expires in %d days", daysToExpiry))
	}

	return &LicenseStatus{
		Status:       state.Status,
		Valid:        valid,
		DaysToExpiry: daysToExpiry,
		Warnings:     warnings,
	}, nil
}

func (m *Manager) heartbeatConfig(licenseKey, fingerprint string) HeartbeatConfig {
	heartbeatInterval := 15 * time.Minute
	if m.config.HeartbeatInterval > 0 {
		heartbeatInterval = time.Duration(m.config.HeartbeatInterval) * time.Second
	}

	gracePeriod := 72 * time.Hour
	if m.config.GracePeriodHours > 0 {
		gracePeriod = time.Duration(m.config.GracePeriodHours) * time.Hour
	}

	endpoint := "https://api.ravnd.ai/v1/heartbeat"
	if m.config.HeartbeatEndpoint != "" {
		endpoint = m.config.HeartbeatEndpoint
	}

	return HeartbeatConfig{
		Endpoint:          endpoint,
		Interval:          heartbeatInterval,
		GracePeriod:       gracePeriod,
		LicenseKey:        licenseKey,
		DeviceFingerprint: fingerprint,
		Version:           m.config.Version,
		PublicKey:         m.validator.publicKey,
		PQCPublicKey:      m.validator.PQCPublicKey,
		LeaseStatePath:    m.config.LeaseStatePath,
		TLSPinSHA256:      m.config.TLSPinSHA256,
	}
}

func (m *Manager) Activate(licenseKey string) error {
	license, err := m.store.Get(licenseKey)
	if err != nil {
		return fmt.Errorf("failed to retrieve license: %w", err)
	}

	result, err := m.validator.Validate(license)
	if err != nil {
		return fmt.Errorf("failed to validate license: %w", err)
	}
	if !result.Valid {
		return fmt.Errorf("license validation failed: %s", result.Error)
	}

	fingerprint, err := m.deviceMgr.generateFingerprint(&DeviceInfo{
		Name: "ravnd-server",
		Type: "server",
	})
	if err != nil {
		return fmt.Errorf("failed to generate device fingerprint: %w", err)
	}

	if err := m.deviceMgr.Register(licenseKey, &DeviceInfo{
		Name: "ravnd-server",
		Type: "server",
	}); err != nil {
		return fmt.Errorf("failed to register device: %w", err)
	}

	leaseStore, err := NewLeaseStateStore(m.config.LeaseStatePath, fingerprint)
	if err != nil {
		return fmt.Errorf("failed to create lease state store: %w", err)
	}

	heartbeat, err := NewHeartbeatService(
		m.heartbeatConfig(licenseKey, fingerprint),
		leaseStore,
		m.clockGuard,
	)
	if err != nil {
		return fmt.Errorf("failed to create heartbeat service: %w", err)
	}

	m.mu.Lock()
	m.activeLicense = licenseKey
	m.heartbeat = heartbeat
	m.leaseStore = leaseStore
	m.mu.Unlock()

	if err := heartbeat.Start(context.Background()); err != nil {
		return fmt.Errorf("failed to start heartbeat service: %w", err)
	}

	log.Printf("[LICENSE] Activated license %s (tier=%s, devices=%d/%d)",
		licenseKey, license.Type, len(license.Devices), license.DeviceLimit)

	return nil
}

func (m *Manager) Stop() error {
	m.mu.RLock()
	hb := m.heartbeat
	m.mu.RUnlock()

	if hb != nil {
		return hb.Stop()
	}
	return nil
}

func (m *Manager) getCurrentLeaseState() LeaseState {
	m.mu.RLock()
	hb := m.heartbeat
	m.mu.RUnlock()

	if hb == nil {
		return LeaseState{Status: LeaseStatusDegraded}
	}

	return hb.GetCurrentState()
}

func (m *Manager) validateFeatureFromLocalLicense(feature string) error {
	m.mu.RLock()
	licenseKey := m.activeLicense
	m.mu.RUnlock()

	if licenseKey == "" {
		return ErrInvalidLicense
	}

	license, err := m.store.Get(licenseKey)
	if err != nil {
		return ErrInvalidLicense
	}

	if !license.HasFeature(feature) {
		return ErrFeatureNotLicensed
	}

	return nil
}

func (m *Manager) getTierFromLocalLicense() (string, error) {
	m.mu.RLock()
	licenseKey := m.activeLicense
	m.mu.RUnlock()

	if licenseKey == "" {
		return constants.LicenseTierStandard, nil
	}

	license, err := m.store.Get(licenseKey)
	if err != nil {
		return constants.LicenseTierStandard, nil
	}

	return license.Type, nil
}

func isStarterFeature(feature string) bool {
	starterFeatures := []string{
		FeatureBasicLogging,
		FeatureAlerts,
	}
	return contains(starterFeatures, feature)
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}
