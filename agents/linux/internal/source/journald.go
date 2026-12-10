package source

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"
)

var (
	ErrJournalStopped = errors.New("journalctl stopped")

	AuthMatches = []string{"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"}
)

type Starter func(ctx context.Context, cursor string, matches []string) (io.ReadCloser, func() error, error)

type journalLine struct {
	text   string
	cursor string
}

type journalState struct {
	Cursor string `json:"cursor"`
}

type Journal struct {
	ctx       context.Context
	statePath string
	matches   []string
	start     Starter
	lines     chan journalLine
	wait      func() error
	cancel    context.CancelFunc
	committed string
	pending   string
	now       func() time.Time
}

func NewJournal(ctx context.Context, stateDir string, matches []string, start Starter) (*Journal, error) {
	j := &Journal{ctx: ctx, statePath: stateFile(stateDir, "journald"), matches: matches, start: start, now: time.Now}
	var saved journalState
	if _, err := loadState(j.statePath, &saved); err != nil {
		return nil, err
	}
	j.committed = saved.Cursor
	j.pending = saved.Cursor
	return j, nil
}

func ExecJournalctl(ctx context.Context, cursor string, matches []string) (io.ReadCloser, func() error, error) {
	args := []string{"--follow", "--output=json", "--no-pager"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--lines=0")
	}
	cmd := exec.CommandContext(ctx, "journalctl", append(args, matches...)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, fmt.Errorf("journalctl stdout: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("start journalctl: %w", err)
	}
	return stdout, cmd.Wait, nil
}

func (j *Journal) Name() string {
	return "journald"
}

func (j *Journal) ensureRunning() error {
	if j.lines != nil {
		return nil
	}
	ctx, cancel := context.WithCancel(j.ctx)
	stdout, wait, err := j.start(ctx, j.committed, j.matches)
	if err != nil {
		cancel()
		return err
	}
	j.cancel, j.wait = cancel, wait
	j.lines = make(chan journalLine, 256)
	go pumpJournal(ctx, stdout, j.lines)
	return nil
}

func pumpJournal(ctx context.Context, stdout io.Reader, lines chan<- journalLine) {
	defer close(lines)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var entry struct {
			Cursor string `json:"__CURSOR"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) != nil || entry.Cursor == "" {
			continue
		}
		select {
		case lines <- journalLine{text: scanner.Text(), cursor: entry.Cursor}:
		case <-ctx.Done():
			return
		}
	}
}

func (j *Journal) Read(max int) ([]Record, error) {
	if err := j.ensureRunning(); err != nil {
		return nil, err
	}
	readAt := j.now()
	var records []Record
	for len(records) < max {
		select {
		case line, ok := <-j.lines:
			if !ok {
				return records, j.restart()
			}
			j.pending = line.cursor
			records = append(records, Record{ReadAt: readAt, Message: line.text, Collector: "journald", Position: "journal:" + line.cursor})
		default:
			return records, nil
		}
	}
	return records, nil
}

func (j *Journal) restart() error {
	err := j.stop(false)
	j.lines = nil
	return errors.Join(ErrJournalStopped, err)
}

func (j *Journal) stop(closing bool) error {
	if j.cancel == nil {
		return nil
	}
	j.cancel()
	j.cancel = nil
	waitErr := j.wait()
	if closing {
		return nil
	}
	if waitErr != nil {
		return fmt.Errorf("journalctl exited: %w", waitErr)
	}
	return nil
}

func (j *Journal) Commit() error {
	if err := saveState(j.statePath, journalState{Cursor: j.pending}); err != nil {
		return err
	}
	j.committed = j.pending
	return nil
}

func (j *Journal) Close() error {
	return j.stop(true)
}
