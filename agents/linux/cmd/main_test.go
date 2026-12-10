package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
)

func TestOpenSourcesOpensConfiguredFiles(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg := agentconfig.Config{
		StateDir: filepath.Join(dir, "state"),
		Sources:  []agentconfig.Source{{Kind: agentconfig.KindFile, Path: logPath}},
	}
	sources, err := openSources(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open sources: %v", err)
	}
	if len(sources) != 1 || sources[0].Name() != "file:"+logPath {
		t.Fatalf("sources %v, want one file source for %s", sources, logPath)
	}
	if err := closeSources(sources); err != nil {
		t.Fatalf("close sources: %v", err)
	}
}

func TestOpenSourcesReportsMissingFile(t *testing.T) {
	cfg := agentconfig.Config{
		StateDir: t.TempDir(),
		Sources:  []agentconfig.Source{{Kind: agentconfig.KindFile, Path: "/nonexistent/ravnd/test.log"}},
	}
	if _, err := openSources(t.Context(), cfg); err == nil {
		t.Fatal("a missing log file must be reported, not ignored")
	}
}
