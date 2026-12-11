package periodic

import (
	"context"
	"io"
	"log"
	"time"
)

type Job struct {
	Name       string
	Every      time.Duration
	RunAtStart bool
	Logger     *log.Logger
	Do         func(ctx context.Context) error
}

func Run(ctx context.Context, job Job) {
	if job.Every <= 0 || job.Do == nil {
		return
	}
	logger := job.Logger
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	last := ""
	if job.RunAtStart {
		last = attempt(ctx, job, logger, last)
	}
	ticker := time.NewTicker(job.Every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			last = attempt(ctx, job, logger, last)
		}
	}
}

func attempt(ctx context.Context, job Job, logger *log.Logger, last string) string {
	problem := ""
	if err := job.Do(ctx); err != nil && ctx.Err() == nil {
		problem = err.Error()
	}
	if problem != "" && problem != last {
		logger.Printf("%s: %s", job.Name, problem)
	}
	return problem
}
