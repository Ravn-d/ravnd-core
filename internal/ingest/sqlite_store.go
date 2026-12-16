package ingest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

const insertEventSQL = `
	INSERT INTO log_events (
		timestamp, source, severity, event_type, message, raw_log, parsed_data,
		host, agent_id, severity_id, class_uid, status_id,
		username, source_ip, target_ip, source_port, target_port, protocol,
		process_name, process_id, command_line, ingest_key
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(ingest_key) WHERE ingest_key IS NOT NULL DO NOTHING
	RETURNING id`

type StoredEvent struct {
	ID    string
	Event logparse.Event
}

type Detector interface {
	Detect(ctx context.Context, tx *sql.Tx, events []StoredEvent) error
}

type SQLiteStore struct {
	db       *sql.DB
	detector Detector
}

func NewSQLiteStore(db *sql.DB) *SQLiteStore {
	return &SQLiteStore{db: db}
}

func (s *SQLiteStore) WithDetector(detector Detector) *SQLiteStore {
	return &SQLiteStore{db: s.db, detector: detector}
}

func (s *SQLiteStore) InsertBatch(ctx context.Context, records []Record) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin batch: %w", err)
	}
	stored := make([]StoredEvent, 0, len(records))
	for i, record := range records {
		id, err := insertEvent(ctx, tx, record)
		if err != nil {
			return 0, rollback(tx, fmt.Errorf("store log %d: %w", i, err))
		}
		if id != "" {
			stored = append(stored, StoredEvent{ID: id, Event: record.Event})
		}
	}
	if s.detector != nil {
		if err := s.detector.Detect(ctx, tx, stored); err != nil {
			return 0, rollback(tx, fmt.Errorf("run detection rules: %w", err))
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit batch: %w", err)
	}
	return len(stored), nil
}

func rollback(tx *sql.Tx, cause error) error {
	if err := tx.Rollback(); err != nil {
		return errors.Join(cause, fmt.Errorf("rollback batch: %w", err))
	}
	return cause
}

func insertEvent(ctx context.Context, tx *sql.Tx, record Record) (string, error) {
	ev := record.Event
	parsed, err := json.Marshal(ev.Parsed)
	if err != nil {
		return "", fmt.Errorf("encode parsed data: %w", err)
	}
	var id string
	err = tx.QueryRowContext(ctx, insertEventSQL,
		ev.Timestamp.UTC(), legacySource(ev), legacySeverity(ev.SeverityID), legacyEventType(ev.ClassUID),
		ev.Message, ev.RawLog, string(parsed),
		nullString(ev.Host), nullString(ev.AgentID), ev.SeverityID, ev.ClassUID, ev.StatusID,
		nullString(ev.Username), nullString(ev.SourceIP), nullString(ev.TargetIP),
		nullInt(ev.SourcePort), nullInt(ev.TargetPort), nullString(ev.Protocol),
		nullString(ev.ProcessName), nullInt(ev.ProcessID), nullString(ev.CommandLine), nullString(record.Key),
	).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("insert log event: %w", err)
	}
	return id, nil
}

func nullString(s string) sql.NullString {
	return sql.NullString{String: s, Valid: s != ""}
}

func nullInt(n int) sql.NullInt64 {
	return sql.NullInt64{Int64: int64(n), Valid: n != 0}
}

func legacySource(ev logparse.Event) string {
	if ev.Host != "" {
		return ev.Host
	}
	return ev.AgentID
}

func legacySeverity(severityID int) string {
	switch severityID {
	case logparse.SeverityFatal, logparse.SeverityCritical:
		return "critical"
	case logparse.SeverityHigh:
		return "high"
	case logparse.SeverityMedium:
		return "medium"
	case logparse.SeverityLow:
		return "low"
	default:
		return "info"
	}
}

func legacyEventType(classUID int) string {
	switch classUID {
	case logparse.ClassAuthentication:
		return "authentication"
	case logparse.ClassAuthorizeSession:
		return "privilege_escalation"
	case logparse.ClassFileActivity:
		return "file_access"
	case logparse.ClassProcessActivity:
		return "process_execution"
	case logparse.ClassNetworkActivity:
		return "network_connection"
	case logparse.ClassHTTPActivity, logparse.ClassDNSActivity:
		return "network_activity"
	case logparse.ClassDetectionFinding:
		return "security_violation"
	default:
		return "unknown"
	}
}
