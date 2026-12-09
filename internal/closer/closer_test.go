package closer_test

import (
	"errors"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

var (
	errClose = errors.New("close failed")
	errWork  = errors.New("work failed")
)

type stubCloser struct {
	err error
}

func (s stubCloser) Close() error {
	return s.err
}

func run(workErr, closeErr error) (err error) {
	defer closer.Join(&err, stubCloser{err: closeErr}, "stub")
	return workErr
}

func TestJoinKeepsBothErrors(t *testing.T) {
	err := run(errWork, errClose)
	if !errors.Is(err, errWork) || !errors.Is(err, errClose) {
		t.Fatalf("got %v, want both work and close errors", err)
	}
}

func TestJoinLeavesSuccessAlone(t *testing.T) {
	if err := run(nil, nil); err != nil {
		t.Fatalf("got %v, want nil", err)
	}
}

func TestJoinFuncReportsCloseError(t *testing.T) {
	var err error
	closer.JoinFunc(&err, func() error { return errClose }, "fn")
	if !errors.Is(err, errClose) {
		t.Fatalf("got %v, want %v", err, errClose)
	}
}
