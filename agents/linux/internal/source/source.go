package source

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Record struct {
	ReadAt    time.Time
	Message   string
	Collector string
	Path      string
	Position  string
	start     int64
}

type Source interface {
	Name() string
	Read(max int) ([]Record, error)
	Commit() error
	Close() error
}

func stateFile(dir, name string) string {
	clean := strings.NewReplacer("/", "_", " ", "_").Replace(strings.Trim(name, "/"))
	return filepath.Join(dir, clean+".state.json")
}

func saveState(path string, value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}

func loadState(path string, value any) (bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read state %s: %w", path, err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		return false, fmt.Errorf("decode state %s: %w", path, err)
	}
	return true, nil
}
