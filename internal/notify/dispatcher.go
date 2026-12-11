package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const (
	batchSize   = 50
	sendTimeout = 30 * time.Second
)

var RetryWaits = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, 30 * time.Minute}

type Dispatcher struct {
	store   *Store
	alerts  *detect.AlertStore
	logger  *log.Logger
	now     func() time.Time
	senders func(Channel) (Sender, error)
}

func NewDispatcher(db *sql.DB, logger *log.Logger) *Dispatcher {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Dispatcher{
		store: NewStore(db), alerts: detect.NewAlertStore(db), logger: logger, now: time.Now, senders: SenderFor,
	}
}

func (d *Dispatcher) WithClock(now func() time.Time) *Dispatcher {
	clone := *d
	clone.now = now
	clone.store = d.store.WithClock(now)
	return &clone
}

func (d *Dispatcher) WithSenders(senders func(Channel) (Sender, error)) *Dispatcher {
	clone := *d
	clone.senders = senders
	return &clone
}

func (d *Dispatcher) Run(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		problem := ""
		if err := d.Tick(ctx); err != nil && ctx.Err() == nil {
			problem = err.Error()
		}
		if problem != "" && problem != last {
			d.logger.Printf("notify: %s", problem)
		}
		last = problem
	}
}

func (d *Dispatcher) Tick(ctx context.Context) error {
	channels, err := d.store.Channels(ctx)
	if err != nil {
		return err
	}
	var problems []error
	for _, channel := range channels {
		if err := d.serve(ctx, channel); err != nil {
			problems = append(problems, fmt.Errorf("channel %s (%s): %w", channel.ID, channel.Target(), err))
		}
	}
	return errors.Join(problems...)
}

func (d *Dispatcher) serve(ctx context.Context, channel Channel) error {
	sender, err := d.senders(channel)
	if err != nil {
		return err
	}
	minimum, err := detect.SeverityRank(channel.MinSeverity)
	if err != nil {
		return fmt.Errorf("minimum severity: %w", err)
	}
	pending, err := d.store.pending(ctx, channel.ID, d.now(), batchSize)
	if err != nil {
		return err
	}
	for _, alert := range pending {
		result := d.deliver(ctx, channel, sender, minimum, alert)
		if err := d.store.record(ctx, channel.ID, alert.AlertID, result); err != nil {
			return err
		}
		d.report(channel, alert.AlertID, result)
	}
	return nil
}

func skipReason(channel Channel, minimum int, alert pendingAlert) string {
	rank, err := detect.SeverityRank(alert.Severity)
	switch {
	case err != nil:
		return "the alert has an unknown severity"
	case rank < minimum:
		return "below the minimum severity of this channel"
	case !alert.Announce:
		return "found by replaying stored events"
	case alert.CreatedAt.Before(channel.CreatedAt):
		return "raised before this channel was added"
	}
	return ""
}

func (d *Dispatcher) deliver(ctx context.Context, channel Channel, sender Sender, minimum int, alert pendingAlert) outcome {
	if reason := skipReason(channel, minimum, alert); reason != "" {
		return outcome{Status: statusSkipped, Detail: reason}
	}
	attempts := alert.Attempts + 1
	err := d.send(ctx, sender, alert.AlertID)
	if err == nil {
		return outcome{Status: statusSent, Attempts: attempts}
	}
	if attempts > len(RetryWaits) {
		return outcome{Status: statusFailed, Attempts: attempts, Detail: err.Error()}
	}
	return outcome{Status: statusRetry, Attempts: attempts, NextAttempt: d.now().Add(RetryWaits[attempts-1]), Detail: err.Error()}
}

func (d *Dispatcher) send(ctx context.Context, sender Sender, alertID string) error {
	alert, err := d.alerts.Get(ctx, alertID)
	if err != nil {
		return err
	}
	withEvents, err := d.alerts.Evidence(ctx, alert, EvidenceLines)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	return sender.Send(ctx, NewMessage(withEvents))
}

func (d *Dispatcher) report(channel Channel, alertID string, result outcome) {
	switch result.Status {
	case statusSent:
		d.logger.Printf("notify: alert %s sent to %s", alertID, channel.Target())
	case statusRetry:
		d.logger.Printf("notify: alert %s not sent to %s, next try at %s: %s",
			alertID, channel.Target(), result.NextAttempt.UTC().Format(time.RFC3339), result.Detail)
	case statusFailed:
		d.logger.Printf("notify: gave up sending alert %s to %s after %d tries: %s",
			alertID, channel.Target(), result.Attempts, result.Detail)
	}
}
