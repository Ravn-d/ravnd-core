package license

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/denisbrodbeck/machineid"
)

type DeviceManager struct {
	store *Storage
}

func NewDeviceManager() (*DeviceManager, error) {
	store, err := NewStorage("")
	if err != nil {
		return nil, fmt.Errorf("failed to create storage: %w", err)
	}

	return &DeviceManager{
		store: store,
	}, nil
}

func (m *DeviceManager) Register(licenseKey string, info *DeviceInfo) error {
	fingerprint, err := m.generateFingerprint(info)
	if err != nil {
		return fmt.Errorf("failed to generate device fingerprint: %w", err)
	}

	devices, err := m.store.GetDevices(licenseKey)
	if err != nil {
		return fmt.Errorf("failed to get devices: %w", err)
	}

	for _, device := range devices {
		if device.Fingerprint == fingerprint {
			return nil
		}
	}

	license, err := m.store.Get(licenseKey)
	if err != nil {
		return fmt.Errorf("failed to get license: %w", err)
	}

	if len(devices) >= license.DeviceLimit {
		return fmt.Errorf("device limit reached for license")
	}

	device := &Device{
		Fingerprint: fingerprint,
		Info:        info,
		Status:      "active",
	}

	if err := m.store.AddDevice(licenseKey, device); err != nil {
		return fmt.Errorf("failed to add device: %w", err)
	}

	return nil
}

func (m *DeviceManager) Deregister(licenseKey string, fingerprint string) error {
	if err := m.store.RemoveDevice(licenseKey, fingerprint); err != nil {
		return fmt.Errorf("failed to remove device: %w", err)
	}
	return nil
}

func (m *DeviceManager) generateFingerprint(info *DeviceInfo) (string, error) {
	machineID, err := machineid.ProtectedID("loganalyzer")
	if err != nil {
		return "", fmt.Errorf("failed to get machine ID: %w", err)
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		return "", fmt.Errorf("failed to get network interfaces: %w", err)
	}

	var macs []string
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 && len(iface.HardwareAddr) > 0 {
			macs = append(macs, iface.HardwareAddr.String())
		}
	}

	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("failed to get hostname: %w", err)
	}

	fingerprint := strings.Join([]string{
		machineID,
		strings.Join(macs, ","),
		hostname,
		runtime.GOOS,
		runtime.GOARCH,
		info.Name,
		info.Type,
	}, "|")

	hash := sha256.Sum256([]byte(fingerprint))
	return base64.URLEncoding.EncodeToString(hash[:]), nil
}
