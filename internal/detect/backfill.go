package detect

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
)

const backfillPage = 500

func Backfill(ctx context.Context, db *sql.DB, rules []Rule, since time.Time) (examined int, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin backfill: %w", err)
	}
	detector := NewDetector(rules).Quiet()
	for offset := 0; ; offset += backfillPage {
		page, err := storedEvents(ctx, tx, since, offset)
		if err == nil && len(page) > 0 {
			err = detector.Detect(ctx, tx, page)
		}
		if err != nil {
			if rbErr := tx.Rollback(); rbErr != nil {
				return 0, fmt.Errorf("%w (rollback: %w)", err, rbErr)
			}
			return 0, err
		}
		examined += len(page)
		if len(page) < backfillPage {
			break
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit backfill: %w", err)
	}
	return examined, nil
}

func storedEvents(ctx context.Context, tx *sql.Tx, since time.Time, offset int) (events []ingest.StoredEvent, err error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, timestamp, COALESCE(host, ''), COALESCE(agent_id, ''), severity_id, class_uid, status_id,
			message, COALESCE(username, ''), COALESCE(source_ip, ''), COALESCE(process_name, ''), COALESCE(command_line, ''),
			COALESCE(parsed_data, '{}')
		FROM log_events WHERE timestamp >= ?
		ORDER BY timestamp, id LIMIT ? OFFSET ?`, since.UTC(), backfillPage, offset)
	if err != nil {
		return nil, fmt.Errorf("read stored events: %w", err)
	}
	defer closer.Join(&err, rows, "stored event rows")
	for rows.Next() {
		var stored ingest.StoredEvent
		var parsed string
		ev := &stored.Event
		if err := rows.Scan(&stored.ID, &ev.Timestamp, &ev.Host, &ev.AgentID, &ev.SeverityID, &ev.ClassUID, &ev.StatusID,
			&ev.Message, &ev.Username, &ev.SourceIP, &ev.ProcessName, &ev.CommandLine, &parsed); err != nil {
			return nil, fmt.Errorf("read stored event: %w", err)
		}
		ev.Parsed = map[string]string{}
		if err := json.Unmarshal([]byte(parsed), &ev.Parsed); err != nil {
			return nil, fmt.Errorf("read parsed fields of event %s: %w", stored.ID, err)
		}
		events = append(events, stored)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read stored events: %w", err)
	}
	return events, nil
}

func CountMatches(ctx context.Context, db *sql.DB, rules []Rule, since time.Time) (matches map[string]int, examined int, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("begin read: %w", err)
	}
	defer closer.JoinFunc(&err, tx.Rollback, "read transaction")
	matches = make(map[string]int, len(rules))
	for offset := 0; ; offset += backfillPage {
		page, err := storedEvents(ctx, tx, since, offset)
		if err != nil {
			return nil, 0, err
		}
		for _, rule := range rules {
			for _, stored := range page {
				if rule.Matches(stored.Event) {
					matches[rule.ID]++
				}
			}
		}
		examined += len(page)
		if len(page) < backfillPage {
			return matches, examined, nil
		}
	}
}
