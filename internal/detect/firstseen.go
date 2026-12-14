package detect

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

type learnMode int

const (
	learnByTime learnMode = iota
	learnAlways
	learnNever
)

func (d *Detector) recordFirst(ctx context.Context, tx *sql.Tx, rule Rule, stored ingest.StoredEvent) error {
	ev := stored.Event
	value := fieldValue(ev, rule.FirstSeen.Field)
	group := rule.groupOf(ev)
	if value == "" || hasEmpty(rule.GroupBy, group) {
		return nil
	}
	at := ev.Timestamp.UTC().UnixMicro()
	learning, err := d.isLearning(ctx, tx, rule, learnScope(ev), at)
	if err != nil {
		return err
	}
	added, err := storeSeen(ctx, tx, rule.ID, groupKey(rule.GroupBy, group), value, at, stored.ID)
	if err != nil || !added || learning {
		return err
	}
	return d.record(ctx, tx, rule, stored)
}

func hasEmpty(fields []string, group map[string]string) bool {
	for _, field := range fields {
		if group[field] == "" {
			return true
		}
	}
	return false
}

func learnScope(ev logparse.Event) string {
	if ev.Host != "" {
		return "host=" + ev.Host
	}
	return "agent=" + ev.AgentID
}

func (d *Detector) isLearning(ctx context.Context, tx *sql.Tx, rule Rule, scope string, at int64) (bool, error) {
	if _, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO rule_learning (rule_id, scope, started_micros) VALUES (?, ?, ?)`,
		rule.ID, scope, at); err != nil {
		return false, fmt.Errorf("start learning: %w", err)
	}
	switch d.learn {
	case learnAlways:
		return true, nil
	case learnNever:
		return false, nil
	case learnByTime:
	}
	var started int64
	if err := tx.QueryRowContext(ctx,
		`SELECT started_micros FROM rule_learning WHERE rule_id = ? AND scope = ?`,
		rule.ID, scope).Scan(&started); err != nil {
		return false, fmt.Errorf("read learning start: %w", err)
	}
	return at < started+rule.FirstSeen.Learn.Std().Microseconds(), nil
}

func storeSeen(ctx context.Context, tx *sql.Tx, ruleID, key, value string, at int64, eventID string) (bool, error) {
	result, err := tx.ExecContext(ctx,
		`INSERT OR IGNORE INTO rule_seen (rule_id, group_key, value, first_micros, event_id) VALUES (?, ?, ?, ?, ?)`,
		ruleID, key, value, at, eventID)
	if err != nil {
		return false, fmt.Errorf("store first value: %w", err)
	}
	added, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store first value: %w", err)
	}
	return added > 0, nil
}

func (d *Detector) withLearning(mode learnMode) *Detector {
	d.learn = mode
	return d
}
