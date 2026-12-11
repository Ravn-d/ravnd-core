package notify

import (
	"context"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	statusSent    = "sent"
	statusRetry   = "retry"
	statusFailed  = "failed"
	statusSkipped = "skipped"
)

type pendingAlert struct {
	AlertID   string
	Severity  string
	CreatedAt time.Time
	Announce  bool
	Attempts  int
}

type outcome struct {
	Status      string
	Attempts    int
	NextAttempt time.Time
	Detail      string
}

func (s *Store) pending(ctx context.Context, channelID string, now time.Time, limit int) (pending []pendingAlert, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id, a.severity, a.created_at, a.announce, COALESCE(d.attempts, 0)
		FROM alerts a
		LEFT JOIN alert_deliveries d ON d.alert_id = a.id AND d.channel_id = ?
		WHERE d.alert_id IS NULL OR (d.status = ? AND d.next_attempt_unix <= ?)
		ORDER BY a.created_at, a.id LIMIT ?`, channelID, statusRetry, now.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("find alerts to deliver: %w", err)
	}
	defer closer.Join(&err, rows, "pending alert rows")
	for rows.Next() {
		var p pendingAlert
		if err := rows.Scan(&p.AlertID, &p.Severity, &p.CreatedAt, &p.Announce, &p.Attempts); err != nil {
			return nil, fmt.Errorf("read alert to deliver: %w", err)
		}
		pending = append(pending, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read alerts to deliver: %w", err)
	}
	return pending, nil
}

func (s *Store) record(ctx context.Context, channelID, alertID string, result outcome) error {
	var next int64
	if !result.NextAttempt.IsZero() {
		next = result.NextAttempt.Unix()
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO alert_deliveries (alert_id, channel_id, status, attempts, next_attempt_unix, last_error, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(alert_id, channel_id) DO UPDATE SET
			status = excluded.status,
			attempts = excluded.attempts,
			next_attempt_unix = excluded.next_attempt_unix,
			last_error = excluded.last_error,
			updated_at = excluded.updated_at`,
		alertID, channelID, result.Status, result.Attempts, next, result.Detail, s.now().UTC()); err != nil {
		return fmt.Errorf("record the delivery of alert %s: %w", alertID, err)
	}
	return nil
}

type Counts struct {
	Sent    int
	Waiting int
	Failed  int
	Skipped int
}

func (s *Store) Counts(ctx context.Context, channelID string) (counts Counts, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT status, COUNT(*) FROM alert_deliveries WHERE channel_id = ? GROUP BY status`, channelID)
	if err != nil {
		return Counts{}, fmt.Errorf("count deliveries: %w", err)
	}
	defer closer.Join(&err, rows, "delivery count rows")
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			return Counts{}, fmt.Errorf("read delivery count: %w", err)
		}
		counts.add(status, n)
	}
	if err := rows.Err(); err != nil {
		return Counts{}, fmt.Errorf("read delivery counts: %w", err)
	}
	return counts, nil
}

func (c *Counts) add(status string, n int) {
	switch status {
	case statusSent:
		c.Sent += n
	case statusRetry:
		c.Waiting += n
	case statusFailed:
		c.Failed += n
	case statusSkipped:
		c.Skipped += n
	}
}

type Failure struct {
	AlertID string
	Error   string
	At      time.Time
}

func (s *Store) Failures(ctx context.Context, channelID string, limit int) (failures []Failure, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT alert_id, last_error, updated_at FROM alert_deliveries
		WHERE channel_id = ? AND status IN (?, ?) ORDER BY updated_at DESC LIMIT ?`,
		channelID, statusFailed, statusRetry, limit)
	if err != nil {
		return nil, fmt.Errorf("list failed deliveries: %w", err)
	}
	defer closer.Join(&err, rows, "failed delivery rows")
	for rows.Next() {
		var f Failure
		if err := rows.Scan(&f.AlertID, &f.Error, &f.At); err != nil {
			return nil, fmt.Errorf("read failed delivery: %w", err)
		}
		failures = append(failures, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read failed deliveries: %w", err)
	}
	return failures, nil
}
