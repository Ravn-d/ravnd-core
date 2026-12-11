package retention

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/settings"
)

const (
	policyKey        = "retention_days"
	defaultBatchSize = 500
	storedTime       = "2006-01-02 15:04:05"
)

type Store struct {
	db       *sql.DB
	settings *settings.Store
	now      func() time.Time
	batch    int
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db, settings: settings.NewStore(db), now: time.Now, batch: defaultBatchSize}
}

func (s *Store) WithClock(now func() time.Time) *Store {
	clone := *s
	clone.now = now
	return &clone
}

func (s *Store) WithBatchSize(size int) *Store {
	clone := *s
	clone.batch = size
	return &clone
}

func (s *Store) Policy(ctx context.Context) (Policy, error) {
	value, found, err := s.settings.Get(ctx, policyKey)
	if err != nil || !found {
		return Policy{}, err
	}
	days, err := strconv.Atoi(value)
	if err != nil {
		return Policy{}, fmt.Errorf("the stored retention period %q is not a number: %w", value, err)
	}
	policy := Policy{Days: days}
	if err := policy.validate(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

func (s *Store) SetPolicy(ctx context.Context, policy Policy) error {
	if err := policy.validate(); err != nil {
		return err
	}
	return s.settings.Set(ctx, policyKey, strconv.Itoa(policy.Days))
}
