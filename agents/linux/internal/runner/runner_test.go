package runner_test

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/runner"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
)

var errServerDown = errors.New("server down")

type flakySender struct {
	failures int
	batches  [][]string
}

func (s *flakySender) Send(_ context.Context, records []source.Record) error {
	if s.failures > 0 {
		s.failures--
		return errServerDown
	}
	var lines []string
	for _, r := range records {
		lines = append(lines, r.Message)
	}
	s.batches = append(s.batches, lines)
	return nil
}

func write(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func newRunner(t *testing.T, log string, state string, sender runner.Sender) *runner.Runner {
	t.Helper()
	src, err := source.NewFile(log, "syslog", state, true)
	if err != nil {
		t.Fatalf("source: %v", err)
	}
	r := runner.New([]source.Source{src}, sender, 100, time.Millisecond, discardLogger())
	r.SetSleep(func(context.Context, time.Duration) error { return nil })
	return r
}

func discardLogger() *log.Logger {
	return log.New(io.Discard, "", 0)
}

func TestLinesSurviveAnUnreachableServer(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	write(t, logPath, "one\ntwo\n")
	sender := &flakySender{failures: 3}
	r := newRunner(t, logPath, filepath.Join(dir, "state"), sender)

	shipped, err := r.Step(t.Context())
	if err != nil || shipped != 2 {
		t.Fatalf("step shipped %d, err %v", shipped, err)
	}
	if len(sender.batches) != 1 || len(sender.batches[0]) != 2 {
		t.Fatalf("batches %v, want one batch with both lines after the retries", sender.batches)
	}
}

func TestNothingIsCommittedWhenStoppedBeforeSending(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	state := filepath.Join(dir, "state")
	write(t, logPath, "kept\n")
	r := newRunner(t, logPath, state, &flakySender{failures: 1000})
	ctx, cancel := context.WithCancel(t.Context())
	r.SetSleep(func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	})
	if _, err := r.Step(ctx); err == nil {
		t.Fatalf("step returned no error after stop")
	}

	sender := &flakySender{}
	if _, err := newRunner(t, logPath, state, sender).Step(t.Context()); err != nil {
		t.Fatalf("second step: %v", err)
	}
	if len(sender.batches) != 1 || sender.batches[0][0] != "kept" {
		t.Fatalf("batches %v, want the unsent line again", sender.batches)
	}
}
