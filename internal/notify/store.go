package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/randid"
)

type Store struct {
	db  *sql.DB
	now func() time.Time
}

func NewStore(db *sql.DB) *Store {
	return &Store{db: db, now: time.Now}
}

func (s *Store) WithClock(now func() time.Time) *Store {
	return &Store{db: s.db, now: now}
}

func (s *Store) Add(ctx context.Context, channel Channel) (Channel, error) {
	if err := channel.validate(); err != nil {
		return Channel{}, err
	}
	id, err := randid.Hex(4)
	if err != nil {
		return Channel{}, fmt.Errorf("make channel id: %w", err)
	}
	channel.ID = id
	channel.CreatedAt = s.now().UTC()
	settings, err := channel.encodeSettings()
	if err != nil {
		return Channel{}, err
	}
	if _, err := s.db.ExecContext(ctx,
		`INSERT INTO notify_channels (id, kind, min_severity, settings, created_at) VALUES (?, ?, ?, ?, ?)`,
		channel.ID, string(channel.Kind), channel.MinSeverity, settings, channel.CreatedAt); err != nil {
		return Channel{}, fmt.Errorf("store channel: %w", err)
	}
	return channel, nil
}

const channelColumns = `id, kind, min_severity, settings, created_at`

func scanChannel(row interface{ Scan(...any) error }) (Channel, error) {
	var channel Channel
	var kind, settings string
	if err := row.Scan(&channel.ID, &kind, &channel.MinSeverity, &settings, &channel.CreatedAt); err != nil {
		return Channel{}, err
	}
	channel.Kind = Kind(kind)
	if err := channel.decodeSettings(settings); err != nil {
		return Channel{}, err
	}
	return channel, nil
}

func (s *Store) Channels(ctx context.Context) (channels []Channel, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+channelColumns+` FROM notify_channels ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list channels: %w", err)
	}
	defer closer.Join(&err, rows, "channel rows")
	for rows.Next() {
		channel, err := scanChannel(rows)
		if err != nil {
			return nil, fmt.Errorf("read channel: %w", err)
		}
		channels = append(channels, channel)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read channels: %w", err)
	}
	return channels, nil
}

func (s *Store) Channel(ctx context.Context, id string) (Channel, error) {
	channel, err := scanChannel(s.db.QueryRowContext(ctx, `SELECT `+channelColumns+` FROM notify_channels WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Channel{}, fmt.Errorf("%w: %s", ErrNoSuchChannel, id)
	}
	if err != nil {
		return Channel{}, fmt.Errorf("read channel %s: %w", id, err)
	}
	return channel, nil
}

func (s *Store) Remove(ctx context.Context, id string) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin removing channel %s: %w", id, err)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, rollback(tx))
		}
	}()
	result, err := tx.ExecContext(ctx, `DELETE FROM notify_channels WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("remove channel %s: %w", id, err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("remove channel %s: %w", id, err)
	}
	if removed == 0 {
		return fmt.Errorf("%w: %s", ErrNoSuchChannel, id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM alert_deliveries WHERE channel_id = ?`, id); err != nil {
		return fmt.Errorf("remove the delivery records of channel %s: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("finish removing channel %s: %w", id, err)
	}
	return nil
}

func rollback(tx *sql.Tx) error {
	if err := tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		return fmt.Errorf("rollback: %w", err)
	}
	return nil
}
