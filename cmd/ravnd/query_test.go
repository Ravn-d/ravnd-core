package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

type seedEvent struct {
	id, source, severity, message, username, process, host string
}

func newTestProvider(t *testing.T) *sqlite.SQLiteProvider {
	t.Helper()
	ctx := context.Background()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "search.db")
	provider, err := sqlite.NewSQLiteProvider(ctx, cfg)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := provider.RunMigrations(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return provider
}

func newSearchDB(t *testing.T, events []seedEvent) *QueryExecutor {
	t.Helper()
	ctx := context.Background()
	provider := newTestProvider(t)
	for _, e := range events {
		_, err := provider.GetDB().ExecContext(ctx,
			`INSERT INTO log_events (id, timestamp, source, severity, message, username, process_name, host)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			e.id, time.Now().Add(-time.Minute), e.source, e.severity, e.message, e.username, e.process, e.host)
		if err != nil {
			t.Fatalf("insert %s: %v", e.id, err)
		}
	}
	return NewQueryExecutor(provider)
}

var searchSeed = []seedEvent{
	{"e1", "linux", "low", "Failed password for root from 203.0.113.7 port 50301 ssh2", "root", "sshd", "web01"},
	{"e2", "linux", "info", "Accepted publickey for deploy from 192.0.2.10", "deploy", "sshd", "db01"},
	{"e3", "linux", "critical", "susie : user NOT in sudoers", "susie", "sudo", "web01"},
}

func searchIDs(t *testing.T, ex *QueryExecutor, query string) []string {
	t.Helper()
	result, err := ex.Execute(context.Background(), query, 100, "1h")
	if err != nil {
		t.Fatalf("search %q: %v", query, err)
	}
	ids := make([]string, 0, len(result.Rows))
	for _, row := range result.Rows {
		id, ok := row["id"].(string)
		if !ok {
			t.Fatalf("search %q: row id is %T, want string", query, row["id"])
		}
		ids = append(ids, id)
	}
	return ids
}

func TestSearchRejectsUnknownFields(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	for _, query := range []string{
		`{nosuchfield="x"}`,
		`{1=1 OR source="x"}`,
		`{source) OR (1="1"}`,
		`{raw_log="x"}`,
	} {
		_, err := ex.Execute(context.Background(), query, 100, "1h")
		if err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("search %q: want an unknown field error, got %v", query, err)
		}
	}
}

func TestSearchHostUsesHostColumn(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	if got := searchIDs(t, ex, `{host="web01"}`); strings.Join(got, ",") != "e3,e1" && strings.Join(got, ",") != "e1,e3" {
		t.Errorf(`{host="web01"}: want e1 and e3, got %v`, got)
	}
	if got := searchIDs(t, ex, `{hostname="db01"}`); len(got) != 1 || got[0] != "e2" {
		t.Errorf(`{hostname="db01"}: want e2, got %v`, got)
	}
}

func TestSearchResultsIncludeHost(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	result, err := ex.Execute(context.Background(), `{process="sudo"}`, 100, "1h")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(result.Rows) != 1 || result.Rows[0]["host"] != "web01" {
		t.Fatalf("want one row with host web01, got %+v", result.Rows)
	}
}

func TestSearchExistingFiltersStillWork(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	cases := map[string]string{
		`{process="sshd"}`:                   "e2,e1",
		`{level="critical"}`:                 "e3",
		`{user="root"} |= "Failed password"`: "e1",
		`{process="sshd", user!="root"}`:     "e2",
		`{msg=~"sudoers"}`:                   "e3",
		`{source="linux", severity="info"}`:  "e2",
		`|= "203.0.113.7"`:                   "e1",
	}
	for query, want := range cases {
		got := searchIDs(t, ex, query)
		if !sameIDs(got, strings.Split(want, ",")) {
			t.Errorf("search %q: want %s, got %v", query, want, got)
		}
	}
}

func sameIDs(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := make(map[string]bool, len(got))
	for _, id := range got {
		seen[id] = true
	}
	for _, id := range want {
		if !seen[id] {
			return false
		}
	}
	return true
}

func TestSearchRejectsFilterWithoutOperator(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	_, err := ex.Execute(context.Background(), `{process}`, 100, "1h")
	if err == nil || !strings.Contains(err.Error(), "no operator") {
		t.Fatalf("want a no operator error, got %v", err)
	}
}

func TestSearchTableOutput(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	result, err := ex.Execute(context.Background(), `{process="sudo"}`, 100, "1h")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	var out strings.Builder
	if err := outputResults(&out, result, "table"); err != nil {
		t.Fatalf("table output: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want a header and one row, got %d lines:\n%s", len(lines), out.String())
	}
	for _, column := range []string{"TIME", "HOST", "SEVERITY", "USER", "IP", "MESSAGE"} {
		if !strings.Contains(lines[0], column) {
			t.Errorf("header %q lacks column %s", lines[0], column)
		}
	}
	for _, value := range []string{"web01", "critical", "susie", "susie : user NOT in sudoers"} {
		if !strings.Contains(lines[1], value) {
			t.Errorf("row %q lacks %q", lines[1], value)
		}
	}
	if strings.Contains(out.String(), "map[") || strings.Contains(out.String(), "&{") {
		t.Errorf("table output is a raw data dump:\n%s", out.String())
	}
}

func TestSearchTableOutputWithNoRows(t *testing.T) {
	ex := newSearchDB(t, searchSeed)
	result, err := ex.Execute(context.Background(), `{process="nginx"}`, 100, "1h")
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	var out strings.Builder
	if err := outputResults(&out, result, "table"); err != nil {
		t.Fatalf("table output: %v", err)
	}
	if strings.TrimSpace(out.String()) != "No matching events." {
		t.Errorf("want a plain no-results line, got %q", out.String())
	}
}
