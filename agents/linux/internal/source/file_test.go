package source_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
)

func appendText(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
}

func openFile(t *testing.T, path, stateDir string, fromStart bool) *source.File {
	t.Helper()
	src, err := source.NewFile(path, "syslog", stateDir, fromStart)
	if err != nil {
		t.Fatalf("open source: %v", err)
	}
	return src
}

func messages(t *testing.T, src source.Source, max int) []string {
	t.Helper()
	records, err := src.Read(max)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Message)
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func expectMessages(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestNewFileStartsAtEndByDefault(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	appendText(t, log, "old line\n")
	src := openFile(t, log, filepath.Join(dir, "state"), false)
	appendText(t, log, "new line\n")
	expectMessages(t, messages(t, src, 10), "new line")
}

func TestPartialLineWaitsForNewline(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	appendText(t, log, "")
	src := openFile(t, log, filepath.Join(dir, "state"), true)
	appendText(t, log, "complete\nhalf of a li")
	expectMessages(t, messages(t, src, 10), "complete")
	appendText(t, log, "ne\n")
	expectMessages(t, messages(t, src, 10), "half of a line")
}

func TestCommittedPositionSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	state := filepath.Join(dir, "state")
	appendText(t, log, "a\nb\n")
	first := openFile(t, log, state, true)
	expectMessages(t, messages(t, first, 10), "a", "b")
	if err := first.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	appendText(t, log, "c\n")
	second := openFile(t, log, state, false)
	expectMessages(t, messages(t, second, 10), "c")
}

func TestUncommittedLinesAreReadAgainAfterRestart(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	state := filepath.Join(dir, "state")
	appendText(t, log, "a\n")
	first := openFile(t, log, state, true)
	expectMessages(t, messages(t, first, 10), "a")
	if err := first.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	appendText(t, log, "b\n")
	expectMessages(t, messages(t, first, 10), "b")
	second := openFile(t, log, state, false)
	expectMessages(t, messages(t, second, 10), "b")
}

func TestRotationFinishesOldFileThenReadsNewFile(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	appendText(t, log, "")
	src := openFile(t, log, filepath.Join(dir, "state"), true)
	appendText(t, log, "before rotation\n")
	if err := os.Rename(log, log+".1"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	appendText(t, log+".1", "late write to old file\n")
	appendText(t, log, "after rotation\n")
	expectMessages(t, messages(t, src, 10), "before rotation", "late write to old file")
	expectMessages(t, messages(t, src, 10), "after rotation")
}

func TestTruncationRestartsFromTheBeginning(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	appendText(t, log, "first long line of text\n")
	src := openFile(t, log, filepath.Join(dir, "state"), true)
	expectMessages(t, messages(t, src, 10), "first long line of text")
	if err := os.Truncate(log, 0); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	appendText(t, log, "fresh\n")
	expectMessages(t, messages(t, src, 10), "fresh")
}

func TestReadHonoursTheMaximum(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "auth.log")
	appendText(t, log, "1\n2\n3\n")
	src := openFile(t, log, filepath.Join(dir, "state"), true)
	expectMessages(t, messages(t, src, 2), "1", "2")
	expectMessages(t, messages(t, src, 2), "3")
}

func positions(t *testing.T, src source.Source, max int) []string {
	t.Helper()
	records, err := src.Read(max)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	out := make([]string, 0, len(records))
	for _, r := range records {
		out = append(out, r.Position)
	}
	return out
}

func TestFilePositionsAreStableAcrossAnUncommittedRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	appendText(t, path, "one\ntwo\nthree\n")

	first := positions(t, openFile(t, path, dir, true), 10)
	if len(first) != 3 {
		t.Fatalf("want 3 positions, got %v", first)
	}
	seen := map[string]bool{}
	for _, p := range first {
		if p == "" || seen[p] {
			t.Fatalf("positions must be set and unique, got %v", first)
		}
		seen[p] = true
	}

	appendText(t, path, "four\n")
	again := positions(t, openFile(t, path, dir, true), 10)
	if len(again) != 4 || !equal(again[:3], first) {
		t.Fatalf("a re-read after a crash must give the same positions: first %v, again %v", first, again)
	}
}

func TestFilePositionsContinueAfterCommit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	appendText(t, path, "one\ntwo\n")

	src := openFile(t, path, dir, true)
	before := positions(t, src, 10)
	if err := src.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	appendText(t, path, "three\n")
	after := positions(t, openFile(t, path, dir, true), 10)
	if len(after) != 1 || after[0] == before[0] || after[0] == before[1] {
		t.Fatalf("a new line needs a new position: before %v, after %v", before, after)
	}
}
