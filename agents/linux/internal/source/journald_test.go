package source_test

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
)

type fakeJournal struct {
	output  string
	cursors []string
}

func (f *fakeJournal) start(_ context.Context, cursor string, _ []string) (io.ReadCloser, func() error, error) {
	f.cursors = append(f.cursors, cursor)
	return io.NopCloser(strings.NewReader(f.output)), func() error { return nil }, nil
}

const journalLines = `{"__CURSOR":"s=1;i=1","MESSAGE":"first"}
not json at all
{"MESSAGE":"no cursor"}
{"__CURSOR":"s=1;i=2","MESSAGE":"second"}
`

func readAll(t *testing.T, src source.Source) []source.Record {
	t.Helper()
	var all []source.Record
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		records, err := src.Read(10)
		all = append(all, records...)
		if errors.Is(err, source.ErrJournalStopped) {
			return all
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("journal stream did not end")
	return nil
}

func TestJournalSkipsLinesWithoutCursor(t *testing.T) {
	fake := &fakeJournal{output: journalLines}
	src, err := source.NewJournal(t.Context(), t.TempDir(), source.AuthMatches, fake.start)
	if err != nil {
		t.Fatalf("new journal: %v", err)
	}
	records := readAll(t, src)
	if len(records) != 2 || !strings.Contains(records[0].Message, "first") || !strings.Contains(records[1].Message, "second") {
		t.Fatalf("records %+v, want the two lines with a cursor", records)
	}
	if records[0].Collector != "journald" {
		t.Fatalf("collector %q, want journald", records[0].Collector)
	}
}

func TestJournalResumesAfterCommittedCursor(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	fake := &fakeJournal{output: journalLines}
	first, err := source.NewJournal(t.Context(), state, source.AuthMatches, fake.start)
	if err != nil {
		t.Fatalf("new journal: %v", err)
	}
	readAll(t, first)
	if err := first.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	second, err := source.NewJournal(t.Context(), state, source.AuthMatches, fake.start)
	if err != nil {
		t.Fatalf("reopen journal: %v", err)
	}
	readAll(t, second)
	if got := fake.cursors[len(fake.cursors)-1]; got != "s=1;i=2" {
		t.Fatalf("second start used cursor %q, want the committed cursor s=1;i=2", got)
	}
}

func TestJournalRecordsCarryTheirCursorAsPosition(t *testing.T) {
	fake := &fakeJournal{output: journalLines}
	src, err := source.NewJournal(t.Context(), t.TempDir(), source.AuthMatches, fake.start)
	if err != nil {
		t.Fatalf("new journal: %v", err)
	}
	records := readAll(t, src)
	if len(records) != 2 {
		t.Fatalf("want 2 records, got %d", len(records))
	}
	if !strings.HasPrefix(records[0].Position, "journal:") || records[0].Position == records[1].Position {
		t.Fatalf("each journal record needs its own cursor position, got %q and %q", records[0].Position, records[1].Position)
	}
}
