package retention

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const (
	growthWindow = 7 * 24 * time.Hour
	oneDay       = 24 * time.Hour
)

type Usage struct {
	Events        int
	Oldest        time.Time
	DatabaseBytes int64
	EventsPerDay  float64
	BytesPerDay   int64
}

func (s *Store) Usage(ctx context.Context) (Usage, error) {
	var usage Usage
	var oldest sql.NullInt64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*), CAST(strftime('%s', MIN(created_at)) AS INTEGER) FROM log_events`).Scan(&usage.Events, &oldest); err != nil {
		return Usage{}, fmt.Errorf("count logs: %w", err)
	}
	size, err := s.databaseBytes(ctx)
	if err != nil {
		return Usage{}, err
	}
	usage.DatabaseBytes = size
	if usage.Events == 0 || !oldest.Valid {
		return usage, nil
	}
	usage.Oldest = time.Unix(oldest.Int64, 0).UTC()

	now := s.now().UTC()
	window := min(growthWindow, max(now.Sub(usage.Oldest), oneDay))
	var recent int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM log_events WHERE created_at >= ?`, now.Add(-window).Format(storedTime)).Scan(&recent); err != nil {
		return Usage{}, fmt.Errorf("count recent logs: %w", err)
	}
	usage.EventsPerDay = float64(recent) / (float64(window) / float64(oneDay))
	usage.BytesPerDay = int64(float64(usage.DatabaseBytes) / float64(usage.Events) * usage.EventsPerDay)
	return usage, nil
}

func (s *Store) databaseBytes(ctx context.Context) (int64, error) {
	var pages, pageSize int64
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&pages); err != nil {
		return 0, fmt.Errorf("read the database size: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&pageSize); err != nil {
		return 0, fmt.Errorf("read the database size: %w", err)
	}
	return pages * pageSize, nil
}
