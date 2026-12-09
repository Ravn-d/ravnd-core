package textout_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/textout"
)

var errBroken = errors.New("broken pipe")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errBroken
}

func TestTableAlignsColumns(t *testing.T) {
	var buf bytes.Buffer
	w := textout.NewTable(&buf)
	w.Printf("a:\t1\n")
	w.Printf("long key:\t2\n")
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	want := "a:         1\nlong key:  2\n"
	if buf.String() != want {
		t.Fatalf("got %q, want %q", buf.String(), want)
	}
}

func TestPlainWriterKeepsFirstError(t *testing.T) {
	w := textout.New(failingWriter{})
	w.Println("first")
	w.Printf("second %d\n", 2)
	if err := w.Close(); !errors.Is(err, errBroken) {
		t.Fatalf("got %v, want %v", err, errBroken)
	}
}
