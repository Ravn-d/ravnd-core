package detect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

const testAgentID = "rule-test"

func RunTests(ctx context.Context, rule Rule) error {
	var problems []error
	for i, c := range rule.Tests.Fires {
		alerts, err := runCase(ctx, rule, c)
		if err != nil {
			problems = append(problems, fmt.Errorf("fires[%d] %s: %w", i, c.Name, err))
		} else if alerts == 0 {
			problems = append(problems, fmt.Errorf("fires[%d] %s: the rule did not fire", i, c.Name))
		}
	}
	for i, c := range rule.Tests.Silent {
		alerts, err := runCase(ctx, rule, c)
		if err != nil {
			problems = append(problems, fmt.Errorf("silent[%d] %s: %w", i, c.Name, err))
		} else if alerts != 0 {
			problems = append(problems, fmt.Errorf("silent[%d] %s: the rule fired %d alert(s) on activity that must stay quiet", i, c.Name, alerts))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("rule %q: %w", rule.ID, errors.Join(problems...))
}

func runCase(ctx context.Context, rule Rule, c TestCase) (alerts int, err error) {
	dir, err := os.MkdirTemp("", "ravnd-rule-test-")
	if err != nil {
		return 0, fmt.Errorf("make scratch directory: %w", err)
	}
	defer closer.JoinFunc(&err, func() error { return os.RemoveAll(dir) }, "scratch directory")

	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(dir, "rule-test.db")
	provider, err := sqlite.NewSQLiteProvider(ctx, cfg)
	if err != nil {
		return 0, fmt.Errorf("open scratch database: %w", err)
	}
	defer closer.Join(&err, provider, "scratch database")
	if err := provider.RunMigrations(ctx); err != nil {
		return 0, fmt.Errorf("prepare scratch database: %w", err)
	}

	db := provider.GetDB()
	if len(c.Known) > 0 {
		learner := NewDetector([]Rule{rule}).withLearning(learnAlways)
		if _, err := ingest.NewSQLiteStore(db).WithDetector(learner).InsertBatch(ctx, testRecords(c, c.Known)); err != nil {
			return 0, fmt.Errorf("ingest known lines: %w", err)
		}
	}
	detector := NewDetector([]Rule{rule})
	if rule.Kind == KindFirstSeen {
		detector = detector.withLearning(learnNever)
	}
	if _, err := ingest.NewSQLiteStore(db).WithDetector(detector).InsertBatch(ctx, testRecords(c, c.Lines)); err != nil {
		return 0, fmt.Errorf("ingest test lines: %w", err)
	}
	return NewAlertStore(db).CountForRule(ctx, rule.ID)
}

func CheckAll(ctx context.Context, rules []Rule) error {
	var problems []error
	for _, rule := range rules {
		if err := RunTests(ctx, rule); err != nil {
			problems = append(problems, err)
		}
	}
	return errors.Join(problems...)
}

func testRecords(c TestCase, lines []string) []ingest.Record {
	received := time.Now().UTC()
	records := make([]ingest.Record, 0, len(lines))
	for _, line := range lines {
		records = append(records, ingest.Record{Event: logparse.Parse(logparse.Input{
			Line:       line,
			Collector:  c.Collector,
			AgentID:    testAgentID,
			ReceivedAt: received,
			Location:   time.UTC,
		})})
	}
	return records
}
