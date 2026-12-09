package license

import (
	"fmt"
	"os"
	"sync"
	"time"
)

const (
	ClockTolerance = 2 * time.Minute
)

type ClockGuard struct {
	highWaterMark time.Time
	mu            sync.Mutex
}

func NewClockGuard(initialMark time.Time) *ClockGuard {
	return &ClockGuard{
		highWaterMark: initialMark,
	}
}

func (g *ClockGuard) Check() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now()
	if now.Before(g.highWaterMark.Add(-ClockTolerance)) {
		return fmt.Errorf(
			"clock rollback detected: current time %v is before high-water mark %v (tolerance %v)",
			now.Format(time.RFC3339),
			g.highWaterMark.Format(time.RFC3339),
			ClockTolerance,
		)
	}

	return nil
}

func (g *ClockGuard) Update() {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now()
	if now.After(g.highWaterMark) {
		g.highWaterMark = now
	}
}

func (g *ClockGuard) GetHighWaterMark() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.highWaterMark
}

func (g *ClockGuard) SetHighWaterMark(t time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.highWaterMark = t
}

func (g *ClockGuard) CheckFileArtifact(filePath string) error {
	info, err := os.Stat(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to stat file %s: %w", filePath, err)
	}

	modTime := info.ModTime()
	now := time.Now()

	if modTime.After(now.Add(ClockTolerance)) {
		return fmt.Errorf(
			"clock rollback detected via file artifact: %s was modified at %v but current time is %v",
			filePath,
			modTime.Format(time.RFC3339),
			now.Format(time.RFC3339),
		)
	}

	return nil
}
