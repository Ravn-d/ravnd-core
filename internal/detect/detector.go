package detect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/randid"
)

const MatchWindow = time.Hour

type Detector struct {
	rules    *atomic.Pointer[[]Rule]
	now      func() time.Time
	announce bool
	learn    learnMode
}

func NewDetector(rules []Rule) *Detector {
	d := &Detector{rules: &atomic.Pointer[[]Rule]{}, now: time.Now, announce: true}
	d.SetRules(rules)
	return d
}

func (d *Detector) Quiet() *Detector {
	quiet := NewDetector(d.Rules())
	quiet.now, quiet.announce, quiet.learn = d.now, false, d.learn
	return quiet
}

func (d *Detector) SetRules(rules []Rule) {
	owned := append([]Rule(nil), rules...)
	d.rules.Store(&owned)
}

func (d *Detector) Rules() []Rule {
	return append([]Rule(nil), *d.rules.Load()...)
}

func (d *Detector) Detect(ctx context.Context, tx *sql.Tx, events []ingest.StoredEvent) error {
	for _, rule := range *d.rules.Load() {
		handle := d.record
		switch rule.Kind {
		case KindThreshold:
			handle = d.recordHit
		case KindFirstSeen:
			handle = d.recordFirst
		case KindMatch:
		}
		for _, stored := range events {
			if !rule.Matches(stored.Event) {
				continue
			}
			if err := handle(ctx, tx, rule, stored); err != nil {
				return fmt.Errorf("rule %s: %w", rule.ID, err)
			}
		}
	}
	return nil
}

const upsertAlertSQL = `
	INSERT INTO alerts (
		id, dedup_key, rule_id, rule_version, title, severity, severity_id, group_key,
		host, username, source_ip, process_name, agent_id,
		window_start, first_seen, last_seen, event_count, created_at, announce
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
	ON CONFLICT(dedup_key) DO UPDATE SET
		event_count = event_count + 1,
		first_seen = MIN(first_seen, excluded.first_seen),
		last_seen = MAX(last_seen, excluded.last_seen)
	RETURNING id`

func alreadyAlerted(ctx context.Context, tx *sql.Tx, ruleID, eventID string) (bool, error) {
	var found int
	err := tx.QueryRowContext(ctx, `
		SELECT 1 FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id
		WHERE a.rule_id = ? AND ae.event_id = ? LIMIT 1`, ruleID, eventID).Scan(&found)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check event: %w", err)
	}
	return true, nil
}

func (d *Detector) record(ctx context.Context, tx *sql.Tx, rule Rule, stored ingest.StoredEvent) error {
	if seen, err := alreadyAlerted(ctx, tx, rule.ID, stored.ID); err != nil || seen {
		return err
	}
	severityID, err := rule.SeverityID()
	if err != nil {
		return err
	}
	id, err := newAlertID()
	if err != nil {
		return err
	}
	ev := stored.Event
	at := ev.Timestamp.UTC()
	window := at.Truncate(MatchWindow)
	group := rule.groupOf(ev)
	key := groupKey(rule.groupFields(), group)
	dedup := fmt.Sprintf("%s|%s|%d", rule.ID, key, window.Unix())

	var alertID string
	err = tx.QueryRowContext(ctx, upsertAlertSQL,
		id, dedup, rule.ID, rule.Version, rule.Title, rule.Severity, severityID, key,
		nullText(group["host"]), nullText(group["user"]), nullText(group["source_ip"]),
		nullText(group["process"]), nullText(group["agent_id"]),
		window, at, at, d.now().UTC(), d.announce,
	).Scan(&alertID)
	if err != nil {
		return fmt.Errorf("store alert: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)`, alertID, stored.ID); err != nil {
		return fmt.Errorf("link event to alert: %w", err)
	}
	return nil
}

func newAlertID() (string, error) {
	id, err := randid.Hex(6)
	if err != nil {
		return "", fmt.Errorf("make alert id: %w", err)
	}
	return id, nil
}

func nullText(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}
