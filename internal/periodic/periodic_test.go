package periodic_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/periodic"
)

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n, err := b.buf.Write(p)
	if err != nil {
		return n, fmt.Errorf("write: %w", err)
	}
	return n, nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func runFor(t *testing.T, job periodic.Job, runs int32, counter *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		periodic.Run(ctx, job)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for counter.Load() < runs && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the job must stop when its context is cancelled")
	}
	if counter.Load() < runs {
		t.Fatalf("want at least %d runs, got %d", runs, counter.Load())
	}
}

func TestJobRunsAtOnceWhenAskedAndThenAgain(t *testing.T) {
	var runs atomic.Int32
	first := make(chan time.Time, 1)
	started := time.Now()
	job := periodic.Job{Name: "test", Every: 20 * time.Millisecond, RunAtStart: true, Do: func(context.Context) error {
		if runs.Add(1) == 1 {
			first <- time.Now()
		}
		return nil
	}}
	runFor(t, job, 3, &runs)
	if at := <-first; at.Sub(started) > 15*time.Millisecond {
		t.Fatalf("with RunAtStart the first run must not wait for the interval, it took %s", at.Sub(started))
	}
}

func TestJobLogsAProblemOnceUntilItChanges(t *testing.T) {
	var runs atomic.Int32
	out := &safeBuffer{}
	job := periodic.Job{Name: "pruning", Every: 5 * time.Millisecond, Logger: log.New(out, "", 0), Do: func(context.Context) error {
		switch n := runs.Add(1); {
		case n <= 3:
			return errors.New("disk is full")
		case n == 4:
			return nil
		}
		return errors.New("disk is full")
	}}
	runFor(t, job, 6, &runs)
	logged := out.String()
	if got := strings.Count(logged, "pruning: disk is full"); got != 2 {
		t.Fatalf("the same problem must be logged once each time it starts, got %d times:\n%s", got, logged)
	}
}

func TestJobWithoutALoggerOrAnIntervalIsRefusedQuietly(t *testing.T) {
	var runs atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		periodic.Run(t.Context(), periodic.Job{Name: "broken", Do: func(context.Context) error {
			runs.Add(1)
			return nil
		}})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a job without an interval must return at once")
	}
	if runs.Load() != 0 {
		t.Fatal("a job without an interval must not run")
	}
}
