package runner

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
)

const maxBackoff = 30 * time.Second

type Sender interface {
	Send(ctx context.Context, records []source.Record) error
}

type Runner struct {
	sources   []source.Source
	sender    Sender
	batchSize int
	poll      time.Duration
	logger    *log.Logger
	sleep     func(ctx context.Context, d time.Duration) error
}

func New(sources []source.Source, sender Sender, batchSize int, poll time.Duration, logger *log.Logger) *Runner {
	return &Runner{sources: sources, sender: sender, batchSize: batchSize, poll: poll, logger: logger, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("stopped: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

func (r *Runner) Run(ctx context.Context) error {
	for {
		shipped, err := r.Step(ctx)
		if err != nil {
			return err
		}
		if shipped == 0 {
			if err := r.sleep(ctx, r.poll); err != nil {
				return nil
			}
		}
	}
}

func (r *Runner) Step(ctx context.Context) (int, error) {
	batch, used := r.gather()
	if len(batch) == 0 {
		return 0, nil
	}
	if err := r.sendUntilAccepted(ctx, batch); err != nil {
		return 0, err
	}
	for _, src := range used {
		if err := src.Commit(); err != nil {
			r.logger.Printf("commit %s: %v", src.Name(), err)
		}
	}
	return len(batch), nil
}

func (r *Runner) gather() ([]source.Record, []source.Source) {
	var batch []source.Record
	var used []source.Source
	for _, src := range r.sources {
		room := r.batchSize - len(batch)
		if room <= 0 {
			break
		}
		records, err := src.Read(room)
		if err != nil {
			r.logger.Printf("read %s: %v", src.Name(), err)
		}
		if len(records) > 0 {
			batch = append(batch, records...)
			used = append(used, src)
		}
	}
	return batch, used
}

func (r *Runner) sendUntilAccepted(ctx context.Context, batch []source.Record) error {
	backoff := time.Second
	for {
		err := r.sender.Send(ctx, batch)
		if err == nil {
			return nil
		}
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return fmt.Errorf("stopped with %d lines not sent: %w", len(batch), ctx.Err())
		}
		r.logger.Printf("send %d lines failed, retry in %s: %v", len(batch), backoff, err)
		if err := r.sleep(ctx, backoff); err != nil {
			return fmt.Errorf("stopped with %d lines not sent: %w", len(batch), err)
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

func (r *Runner) SetSleep(sleep func(ctx context.Context, d time.Duration) error) {
	r.sleep = sleep
}
