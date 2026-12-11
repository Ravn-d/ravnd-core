package detect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
)

type hit struct {
	eventID  string
	at       int64
	distinct string
}

func (d *Detector) recordHit(ctx context.Context, tx *sql.Tx, rule Rule, stored ingest.StoredEvent) error {
	group := rule.groupOf(stored.Event)
	for _, field := range rule.GroupBy {
		if group[field] == "" {
			return nil
		}
	}
	key := groupKey(rule.GroupBy, group)
	at := stored.Event.Timestamp.UTC().UnixMicro()

	added, err := storeHit(ctx, tx, rule, stored, key, at)
	if err != nil || !added {
		return err
	}
	alertID, err := d.placeHit(ctx, tx, rule, stored.ID, key, group, at)
	if err != nil || alertID == "" {
		return err
	}
	return refreshIncident(ctx, tx, rule.ID, alertID)
}

func storeHit(ctx context.Context, tx *sql.Tx, rule Rule, stored ingest.StoredEvent, key string, at int64) (bool, error) {
	result, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO rule_hits (rule_id, event_id, group_key, at_micros, distinct_value) VALUES (?, ?, ?, ?, ?)`,
		rule.ID, stored.ID, key, at, fieldValue(stored.Event, rule.Threshold.Distinct))
	if err != nil {
		return false, fmt.Errorf("store rule hit: %w", err)
	}
	added, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store rule hit: %w", err)
	}
	return added > 0, nil
}

func (d *Detector) placeHit(ctx context.Context, tx *sql.Tx, rule Rule, eventID, key string, group map[string]string, at int64) (string, error) {
	within := rule.Threshold.Within.Std().Microseconds()
	alertID, err := incidentNear(ctx, tx, rule.ID, key, at-within, at+within)
	if err != nil {
		return "", err
	}
	if alertID != "" {
		return alertID, linkEvent(ctx, tx, alertID, eventID)
	}
	window, err := hitsBetween(ctx, tx, rule.ID, key, at-within, at)
	if err != nil {
		return "", err
	}
	if countHits(window, rule.Threshold.Distinct != "") < rule.Threshold.Count {
		return "", nil
	}
	return d.openIncident(ctx, tx, rule, key, group, window)
}

func incidentNear(ctx context.Context, tx *sql.Tx, ruleID, key string, from, to int64) (string, error) {
	var alertID string
	err := tx.QueryRowContext(ctx, `
		SELECT a.id
		FROM rule_hits h
		JOIN alert_events ae ON ae.event_id = h.event_id
		JOIN alerts a ON a.id = ae.alert_id AND a.rule_id = h.rule_id
		WHERE h.rule_id = ? AND h.group_key = ? AND h.at_micros BETWEEN ? AND ?
		ORDER BY h.at_micros DESC LIMIT 1`, ruleID, key, from, to).Scan(&alertID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("find open incident: %w", err)
	}
	return alertID, nil
}

func hitsBetween(ctx context.Context, tx *sql.Tx, ruleID, key string, after, upTo int64) (hits []hit, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT event_id, at_micros, distinct_value FROM rule_hits
		WHERE rule_id = ? AND group_key = ? AND at_micros > ? AND at_micros <= ?
		ORDER BY at_micros`, ruleID, key, after, upTo)
	if err != nil {
		return nil, fmt.Errorf("count rule hits: %w", err)
	}
	defer closer.Join(&err, rows, "rule hit rows")
	for rows.Next() {
		var h hit
		if err := rows.Scan(&h.eventID, &h.at, &h.distinct); err != nil {
			return nil, fmt.Errorf("read rule hit: %w", err)
		}
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read rule hits: %w", err)
	}
	return hits, nil
}

func countHits(hits []hit, distinct bool) int {
	if !distinct {
		return len(hits)
	}
	seen := make(map[string]struct{}, len(hits))
	for _, h := range hits {
		seen[h.distinct] = struct{}{}
	}
	return len(seen)
}

func (d *Detector) openIncident(ctx context.Context, tx *sql.Tx, rule Rule, key string, group map[string]string, window []hit) (string, error) {
	severityID, err := rule.SeverityID()
	if err != nil {
		return "", err
	}
	id, err := newAlertID()
	if err != nil {
		return "", err
	}
	first := time.UnixMicro(window[0].at).UTC()
	last := time.UnixMicro(window[len(window)-1].at).UTC()
	dedup := fmt.Sprintf("%s|%s|%d", rule.ID, key, window[0].at)

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alerts (
			id, dedup_key, rule_id, rule_version, title, severity, severity_id, group_key,
			host, username, source_ip, process_name, agent_id,
			window_start, first_seen, last_seen, event_count, created_at, announce
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
		id, dedup, rule.ID, rule.Version, rule.Title, rule.Severity, severityID, key,
		nullText(group["host"]), nullText(group["user"]), nullText(group["source_ip"]),
		nullText(group["process"]), nullText(group["agent_id"]),
		first, first, last, d.now().UTC(), d.announce); err != nil {
		return "", fmt.Errorf("store alert: %w", err)
	}
	for _, h := range window {
		if err := linkEvent(ctx, tx, id, h.eventID); err != nil {
			return "", err
		}
	}
	return id, nil
}

func linkEvent(ctx context.Context, tx *sql.Tx, alertID, eventID string) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO alert_events (alert_id, event_id) VALUES (?, ?)`, alertID, eventID); err != nil {
		return fmt.Errorf("link event to alert: %w", err)
	}
	return nil
}

func refreshIncident(ctx context.Context, tx *sql.Tx, ruleID, alertID string) error {
	var count int
	var first, last int64
	err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*), MIN(h.at_micros), MAX(h.at_micros)
		FROM alert_events ae JOIN rule_hits h ON h.event_id = ae.event_id AND h.rule_id = ?
		WHERE ae.alert_id = ?`, ruleID, alertID).Scan(&count, &first, &last)
	if err != nil {
		return fmt.Errorf("measure incident: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE alerts SET event_count = ?, first_seen = ?, last_seen = ? WHERE id = ?`,
		count, time.UnixMicro(first).UTC(), time.UnixMicro(last).UTC(), alertID); err != nil {
		return fmt.Errorf("update alert: %w", err)
	}
	return nil
}
