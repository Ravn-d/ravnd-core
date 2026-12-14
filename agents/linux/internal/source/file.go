package source

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

var errNoInode = errors.New("file system does not report an inode")

type fileState struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type File struct {
	path      string
	collector string
	statePath string
	inode     uint64
	pending   int64
	committed int64
	now       func() time.Time
}

func NewFile(path, collector, stateDir string, fromStart bool) (*File, error) {
	f := &File{path: path, collector: collector, statePath: stateFile(stateDir, path), now: time.Now}
	var saved fileState
	found, err := loadState(f.statePath, &saved)
	if err != nil {
		return nil, err
	}
	inode, size, err := statFile(path)
	if err != nil {
		return nil, err
	}
	f.inode = inode
	switch {
	case found && saved.Inode == inode && saved.Offset <= size:
		f.pending = saved.Offset
	case found || fromStart:
		f.pending = 0
	default:
		f.pending = size
	}
	f.committed = f.pending
	return f, nil
}

func statFile(path string) (uint64, int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, 0, fmt.Errorf("stat %s: %w", path, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("stat %s: %w", path, errNoInode)
	}
	return st.Ino, info.Size(), nil
}

func (f *File) Name() string {
	return "file:" + f.path
}

func (f *File) Read(max int) ([]Record, error) {
	inode, size, err := statFile(f.path)
	if err != nil {
		return nil, err
	}
	if inode != f.inode {
		return f.switchFile(inode, max)
	}
	if size < f.pending {
		f.pending = 0
	}
	return f.readFrom(f.path, max)
}

func (f *File) switchFile(inode uint64, max int) ([]Record, error) {
	rest, err := f.readRotated(max)
	if err != nil || len(rest) > 0 {
		return rest, err
	}
	f.inode = inode
	f.pending = 0
	return f.readFrom(f.path, max)
}

func (f *File) readRotated(max int) ([]Record, error) {
	for _, candidate := range []string{f.path + ".1", f.path + "-" + f.now().Format("20060102")} {
		inode, _, err := statFile(candidate)
		if err == nil && inode == f.inode {
			return f.readFrom(candidate, max)
		}
	}
	return nil, nil
}

func (f *File) readFrom(path string, max int) (records []Record, err error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer closer.Join(&err, file, path)
	if _, err := file.Seek(f.pending, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek %s: %w", path, err)
	}
	reader := bufio.NewReader(file)
	readAt := f.now()
	for len(records) < max {
		line, err := reader.ReadString('\n')
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return records, fmt.Errorf("read %s: %w", path, err)
		}

		start := f.pending
		position := fmt.Sprintf("file:%d:%d", f.inode, start)
		f.pending += int64(len(line))

		text := strings.TrimRight(line, "\r\n")
		if text != "" {
			records = append(records, Record{ReadAt: readAt, Message: text, Collector: f.collector, Path: f.path, Position: position, start: start})
		}
	}
	return records, nil
}

func (f *File) Commit() error {
	if err := saveState(f.statePath, fileState{Inode: f.inode, Offset: f.pending}); err != nil {
		return err
	}
	f.committed = f.pending
	return nil
}

func (f *File) Close() error {
	return nil
}
