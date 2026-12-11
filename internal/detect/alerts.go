package detect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	StatusOpen         = "open"
	StatusAcknowledged = "acknowledged"
	StatusAll          = "all"
)

var ErrAlertNotFound = errors.New("alert not found")

type Alert struct {
	ID          string    `json:"id"`
	RuleID      string    `json:"rule_id"`
	RuleVersion int       `json:"rule_version"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	Group       string    `json:"group"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	EventCount  int       `json:"event_count"`
	Status      string    `json:"status"`
}

type AlertEvent struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Host      string    `json:"host"`
	Message   string    `json:"message"`
}

type AlertWithEvents struct {
	Alert
	Events []AlertEvent `json:"events"`
}

type AlertStore struct {
	db *sql.DB
}

func NewAlertStore(db *sql.DB) *AlertStore {
	return &AlertStore{db: db}
}

const alertColumns = `id, rule_id, rule_version, title, severity, group_key, first_seen, last_seen, event_count, status`

func scanAlert(row interface{ Scan(...any) error }) (Alert, error) {
	var a Alert
	err := row.Scan(&a.ID, &a.RuleID, &a.RuleVersion, &a.Title, &a.Severity, &a.Group,
		&a.FirstSeen, &a.LastSeen, &a.EventCount, &a.Status)
	return a, err
}

func (s *AlertStore) List(ctx context.Context, status string, limit int) (alerts []Alert, err error) {
	query := `SELECT ` + alertColumns + ` FROM alerts`
	var args []any
	if status != StatusAll {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY severity_id DESC, last_seen DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list alerts: %w", err)
	}
	defer closer.Join(&err, rows, "alert rows")
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, fmt.Errorf("read alert: %w", err)
		}
		alerts = append(alerts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read alerts: %w", err)
	}
	return alerts, nil
}

func (s *AlertStore) Get(ctx context.Context, id string) (Alert, error) {
	a, err := scanAlert(s.db.QueryRowContext(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Alert{}, fmt.Errorf("%w: %s", ErrAlertNotFound, id)
	}
	if err != nil {
		return Alert{}, fmt.Errorf("read alert %s: %w", id, err)
	}
	return a, nil
}

const allEvents = -1

func (s *AlertStore) Events(ctx context.Context, id string) ([]AlertEvent, error) {
	return s.events(ctx, id, allEvents)
}

func (s *AlertStore) Evidence(ctx context.Context, alert Alert, maxLines int) (AlertWithEvents, error) {
	events, err := s.events(ctx, alert.ID, maxLines)
	if err != nil {
		return AlertWithEvents{}, err
	}
	return AlertWithEvents{Alert: alert, Events: events}, nil
}

func (s *AlertStore) events(ctx context.Context, id string, limit int) (events []AlertEvent, err error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.timestamp, COALESCE(e.host, ''), e.message
		FROM alert_events ae JOIN log_events e ON e.id = ae.event_id
		WHERE ae.alert_id = ? ORDER BY e.timestamp LIMIT ?`, id, limit)
	if err != nil {
		return nil, fmt.Errorf("list alert events: %w", err)
	}
	defer closer.Join(&err, rows, "alert event rows")
	for rows.Next() {
		var ev AlertEvent
		if err := rows.Scan(&ev.ID, &ev.Timestamp, &ev.Host, &ev.Message); err != nil {
			return nil, fmt.Errorf("read alert event: %w", err)
		}
		events = append(events, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read alert events: %w", err)
	}
	return events, nil
}

func (s *AlertStore) Acknowledge(ctx context.Context, id string, at time.Time) error {
	result, err := s.db.ExecContext(ctx,
		`UPDATE alerts SET status = ?, acknowledged_at = ? WHERE id = ?`, StatusAcknowledged, at.UTC(), id)
	if err != nil {
		return fmt.Errorf("acknowledge alert %s: %w", id, err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("acknowledge alert %s: %w", id, err)
	}
	if changed == 0 {
		return fmt.Errorf("%w: %s", ErrAlertNotFound, id)
	}
	return nil
}

func (s *AlertStore) CountForRule(ctx context.Context, ruleID string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts WHERE rule_id = ?`, ruleID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count alerts for %s: %w", ruleID, err)
	}
	return n, nil
}

func (s *AlertStore) Count(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alerts`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count alerts: %w", err)
	}
	return n, nil
}
