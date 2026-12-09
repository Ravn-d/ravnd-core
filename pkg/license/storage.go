package license

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

type Storage struct {
	basePath string
	mu       sync.RWMutex
	cache    map[string]*License
}

func NewStorage(basePath string) (*Storage, error) {
	if basePath == "" {
		basePath = defaultStoragePath()
	}

	if err := os.MkdirAll(basePath, 0700); err != nil {
		return nil, fmt.Errorf("failed to create storage directory: %w", err)
	}

	return &Storage{
		basePath: basePath,
		cache:    make(map[string]*License),
	}, nil
}

func (s *Storage) Store(license *License) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	data, err := json.Marshal(license)
	if err != nil {
		return fmt.Errorf("failed to marshal license: %w", err)
	}

	filePath := s.getLicensePath(license.Key)
	if err := os.WriteFile(filePath, data, 0600); err != nil {
		return fmt.Errorf("failed to write license file: %w", err)
	}

	s.cache[license.Key] = license

	return nil
}

func (s *Storage) Get(key string) (*License, error) {
	s.mu.RLock()
	if license, ok := s.cache[key]; ok {
		s.mu.RUnlock()
		return license, nil
	}
	s.mu.RUnlock()

	filePath := s.getLicensePath(key)
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read license file: %w", err)
	}

	var license License
	if err := json.Unmarshal(data, &license); err != nil {
		return nil, fmt.Errorf("failed to unmarshal license: %w", err)
	}

	s.mu.Lock()
	s.cache[key] = &license
	s.mu.Unlock()

	return &license, nil
}

func (s *Storage) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.cache, key)

	filePath := s.getLicensePath(key)
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete license file: %w", err)
	}

	return nil
}

func (s *Storage) List() ([]*License, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var licenses []*License
	err := filepath.Walk(s.basePath, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		if info.IsDir() || filepath.Ext(path) != ".json" {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("failed to read license file %s: %w", path, err)
		}

		var license License
		if err := json.Unmarshal(data, &license); err != nil {
			return fmt.Errorf("failed to unmarshal license from %s: %w", path, err)
		}

		licenses = append(licenses, &license)
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to list licenses: %w", err)
	}

	return licenses, nil
}

func (s *Storage) GetDevices(licenseKey string) ([]*Device, error) {
	license, err := s.Get(licenseKey)
	if err != nil {
		return nil, err
	}
	return license.Devices, nil
}

func (s *Storage) AddDevice(licenseKey string, device *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	license, err := s.Get(licenseKey)
	if err != nil {
		return err
	}

	license.Devices = append(license.Devices, device)
	return s.Store(license)
}

func (s *Storage) RemoveDevice(licenseKey string, fingerprint string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	license, err := s.Get(licenseKey)
	if err != nil {
		return err
	}

	for i, device := range license.Devices {
		if device.Fingerprint == fingerprint {
			license.Devices = append(license.Devices[:i], license.Devices[i+1:]...)
			return s.Store(license)
		}
	}

	return fmt.Errorf("device not found")
}

func (s *Storage) getLicensePath(key string) string {
	return filepath.Join(s.basePath, fmt.Sprintf("%s.json", key))
}

func defaultStoragePath() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		configDir = "/var/lib"
	}
	return filepath.Join(configDir, "ravnd", "licenses")
}
