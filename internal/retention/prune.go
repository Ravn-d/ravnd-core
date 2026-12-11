package retention

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type Result struct {
	Policy  Policy
	Cutoff  time.Time
	Deleted int
}

const oldEvents = `SELECT id FROM log_events WHERE created_at < ? ORDER BY created_at, id LIMIT ?`

var pruneSteps = []string{
	`DELETE FROM alert_events WHERE event_id IN (` + oldEvents + `)`,
	`DELETE FROM rule_hits WHERE event_id IN (` + oldEvents + `)`,
	`DELETE FROM log_events WHERE id IN (` + oldEvents + `)`,
}

func (s *Store) Prune(ctx context.Context) (Result, error) {
	policy, err := s.Policy(ctx)
	if err != nil {
		return Result{}, err
	}
	result := Result{Policy: policy}
	if policy.Forever() {
		return result, nil
	}
	result.Cutoff = s.now().UTC().AddDate(0, 0, -policy.Days)
	cutoff := result.Cutoff.Format(storedTime)
	for {
		deleted, err := s.pruneBatch(ctx, cutoff)
		result.Deleted += deleted
		if err != nil {
			return result, err
		}
		if deleted < s.batch {
			return result, nil
		}
	}
}

func (s *Store) pruneBatch(ctx context.Context, cutoff string) (deleted int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin deleting old logs: %w", err)
	}
	defer func() {
		if err != nil {
			if rbErr := tx.Rollback(); rbErr != nil && !errors.Is(rbErr, sql.ErrTxDone) {
				err = errors.Join(err, fmt.Errorf("rollback: %w", rbErr))
			}
		}
	}()
	var affected int64
	for _, step := range pruneSteps {
		result, err := tx.ExecContext(ctx, step, cutoff, s.batch)
		if err != nil {
			return 0, fmt.Errorf("delete old logs: %w", err)
		}
		if affected, err = result.RowsAffected(); err != nil {
			return 0, fmt.Errorf("delete old logs: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("finish deleting old logs: %w", err)
	}
	return int(affected), nil
}

func (s *Store) CountOlderThan(ctx context.Context, policy Policy) (int, error) {
	if policy.Forever() {
		return 0, nil
	}
	cutoff := s.now().UTC().AddDate(0, 0, -policy.Days).Format(storedTime)
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM log_events WHERE created_at < ?`, cutoff).Scan(&n); err != nil {
		return 0, fmt.Errorf("count old logs: %w", err)
	}
	return n, nil
}
