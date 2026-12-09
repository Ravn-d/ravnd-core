package textout

import (
	"fmt"
	"io"
	"text/tabwriter"
)

type flusher interface {
	Flush() error
}

type Writer struct {
	dst   io.Writer
	flush flusher
	err   error
}

func New(dst io.Writer) *Writer {
	return &Writer{dst: dst}
}

func NewTable(dst io.Writer) *Writer {
	tw := tabwriter.NewWriter(dst, 0, 0, 2, ' ', 0)
	return &Writer{dst: tw, flush: tw}
}

func (w *Writer) Printf(format string, args ...any) {
	if w.err != nil {
		return
	}
	_, w.err = fmt.Fprintf(w.dst, format, args...)
}

func (w *Writer) Println(args ...any) {
	if w.err != nil {
		return
	}
	_, w.err = fmt.Fprintln(w.dst, args...)
}

func (w *Writer) Close() error {
	if w.err != nil {
		return w.err
	}
	if w.flush == nil {
		return nil
	}
	if err := w.flush.Flush(); err != nil {
		return fmt.Errorf("flush output: %w", err)
	}
	return nil
}

func (w *Writer) Err() error {
	return w.err
}
