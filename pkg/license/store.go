package license

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "github.com/lib/pq"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

type StoredLicense struct {
	Key           string    `json:"key"`
	Customer      string    `json:"customer"`
	Email         string    `json:"email"`
	Tier          string    `json:"tier"`
	Features      []string  `json:"features"`
	DeviceLimit   int       `json:"device_limit"`
	Status        string    `json:"status"`
	ValidUntil    time.Time `json:"valid_until"`
	Devices       []Device  `json:"devices,omitempty"`
	LastHeartbeat time.Time `json:"last_heartbeat,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type Store struct {
	db *sql.DB
}

func NewStore(databaseURL string) (*Store, error) {
	db, err := sql.Open("postgres", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		return nil, errors.Join(fmt.Errorf("failed to ping database: %w", err), db.Close())
	}

	return &Store{db: db}, nil
}

var ErrLicenseNotFound = errors.New("license not found")

const licenseColumns = `key, customer, email, tier, features, device_limit, status, valid_until, devices, last_heartbeat, created_at, updated_at`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanStoredLicense(row rowScanner) (*StoredLicense, error) {
	var lic StoredLicense
	var featuresJSON, devicesJSON []byte
	var lastHeartbeat sql.NullTime

	if err := row.Scan(&lic.Key, &lic.Customer, &lic.Email, &lic.Tier, &featuresJSON, &lic.DeviceLimit,
		&lic.Status, &lic.ValidUntil, &devicesJSON, &lastHeartbeat, &lic.CreatedAt, &lic.UpdatedAt); err != nil {
		return nil, fmt.Errorf("scan license row: %w", err)
	}
	if err := json.Unmarshal(featuresJSON, &lic.Features); err != nil {
		return nil, fmt.Errorf("decode features of license %s: %w", lic.Key, err)
	}
	if err := json.Unmarshal(devicesJSON, &lic.Devices); err != nil {
		return nil, fmt.Errorf("decode devices of license %s: %w", lic.Key, err)
	}
	if lastHeartbeat.Valid {
		lic.LastHeartbeat = lastHeartbeat.Time
	}
	return &lic, nil
}

func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close license database: %w", err)
	}
	return nil
}

func (s *Store) Migrate() error {
	query := `
	CREATE TABLE IF NOT EXISTS licenses (
		key TEXT PRIMARY KEY,
		customer TEXT NOT NULL,
		email TEXT NOT NULL,
		tier TEXT NOT NULL,
		features JSONB NOT NULL DEFAULT '[]',
		device_limit INTEGER NOT NULL DEFAULT 10,
		status TEXT NOT NULL DEFAULT 'active',
		valid_until TIMESTAMPTZ NOT NULL,
		devices JSONB NOT NULL DEFAULT '[]',
		last_heartbeat TIMESTAMPTZ,
		created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
		updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
	);

	CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status);
	CREATE INDEX IF NOT EXISTS idx_licenses_customer ON licenses(customer);
	`

	if _, err := s.db.Exec(query); err != nil {
		return fmt.Errorf("migrate licenses table: %w", err)
	}
	return nil
}

func (s *Store) Create(ctx context.Context, lic *StoredLicense) error {
	featuresJSON, err := json.Marshal(lic.Features)
	if err != nil {
		return fmt.Errorf("encode features: %w", err)
	}
	devicesJSON, err := json.Marshal(lic.Devices)
	if err != nil {
		return fmt.Errorf("encode devices: %w", err)
	}

	_, err = s.db.ExecContext(ctx,
		`INSERT INTO licenses (key, customer, email, tier, features, device_limit, status, valid_until, devices, created_at, updated_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		lic.Key, lic.Customer, lic.Email, lic.Tier, featuresJSON, lic.DeviceLimit,
		lic.Status, lic.ValidUntil, devicesJSON, lic.CreatedAt, lic.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("insert license: %w", err)
	}
	return nil
}

func (s *Store) GetByKey(ctx context.Context, key string) (*StoredLicense, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+licenseColumns+` FROM licenses WHERE key = $1`, key)
	lic, err := scanStoredLicense(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrLicenseNotFound
	}
	return lic, err
}

func (s *Store) List(ctx context.Context) (licenses []*StoredLicense, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+licenseColumns+` FROM licenses ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("query licenses: %w", err)
	}
	defer closer.Join(&err, rows, "license rows")

	for rows.Next() {
		lic, err := scanStoredLicense(rows)
		if err != nil {
			return nil, err
		}
		licenses = append(licenses, lic)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate licenses: %w", err)
	}
	return licenses, nil
}

func (s *Store) UpdateStatus(ctx context.Context, key, status string) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE licenses SET status = $1, updated_at = NOW() WHERE key = $2`,
		status, key); err != nil {
		return fmt.Errorf("update license status: %w", err)
	}
	return nil
}

func (s *Store) UpdateHeartbeat(ctx context.Context, key, _ string) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE licenses SET last_heartbeat = NOW(), updated_at = NOW() WHERE key = $1`,
		key); err != nil {
		return fmt.Errorf("update license heartbeat: %w", err)
	}
	return nil
}

func (s *Store) RegisterDevice(ctx context.Context, licenseKey, fingerprint, name string) error {
	lic, err := s.GetByKey(ctx, licenseKey)
	if err != nil {
		return err
	}

	for _, d := range lic.Devices {
		if d.Fingerprint == fingerprint {
			return nil
		}
	}

	if len(lic.Devices) >= lic.DeviceLimit {
		return fmt.Errorf("device limit reached (%d/%d)", len(lic.Devices), lic.DeviceLimit)
	}

	lic.Devices = append(lic.Devices, Device{
		Fingerprint: fingerprint,
		Info:        &DeviceInfo{Name: name},
		LastSeen:    time.Now(),
		CreatedAt:   time.Now(),
	})

	devicesJSON, err := json.Marshal(lic.Devices)
	if err != nil {
		return fmt.Errorf("encode devices: %w", err)
	}
	if _, err := s.db.ExecContext(ctx,
		`UPDATE licenses SET devices = $1, updated_at = NOW() WHERE key = $2`,
		devicesJSON, licenseKey); err != nil {
		return fmt.Errorf("update license devices: %w", err)
	}
	return nil
}
