package mcp_test

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/pkg/mcp"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
	"github.com/Ravn-d/ravnd-core/rules"
)

func alertDB(t *testing.T, lines ...string) *sql.DB {
	t.Helper()
	cfg := sqlite.DefaultConfig()
	cfg.Path = filepath.Join(t.TempDir(), "mcp.db")
	provider, err := sqlite.NewSQLiteProvider(t.Context(), cfg)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	if err := provider.RunMigrations(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	builtin, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	records := make([]ingest.Record, 0, len(lines))
	for _, l := range lines {
		records = append(records, ingest.Record{Event: logparse.Parse(logparse.Input{
			Line: l, Collector: "syslog", AgentID: "web01", ReceivedAt: time.Now().UTC(), Location: time.UTC,
		})})
	}
	store := ingest.NewSQLiteStore(provider.GetDB()).WithDetector(detect.NewDetector(builtin))
	if _, err := store.InsertBatch(t.Context(), records); err != nil {
		t.Fatalf("ingest: %v", err)
	}
	return provider.GetDB()
}

func callTool(t *testing.T, db *sql.DB, name string, args map[string]interface{}) (string, bool) {
	t.Helper()
	handler := mcp.NewHandler(true)
	mcp.NewTools(db, true, nil).RegisterAll(handler)
	params := map[string]interface{}{"name": name, "arguments": args}
	resp := handler.Handle(t.Context(), &mcp.Request{JSONRPC: "2.0", Method: "tools/call", ID: float64(1), Params: params})
	if resp.Error != nil {
		t.Fatalf("tools/call failed: %v", resp.Error)
	}
	data, err := json.Marshal(resp.Result)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	var result mcp.ToolsCallResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	if len(result.Content) == 0 {
		t.Fatalf("tool returned no content")
	}
	return result.Content[0].Text, result.IsError
}

const (
	mcpRefused = "Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	mcpAllowed = "Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"
)

func TestGetAlertsReturnsAlertsWithTheirEvidence(t *testing.T) {
	text, isErr := callTool(t, alertDB(t, mcpRefused, mcpAllowed), "get_alerts", map[string]interface{}{})
	if isErr {
		t.Fatalf("get_alerts failed: %s", text)
	}
	var out struct {
		Count  int `json:"count"`
		Alerts []struct {
			RuleID string `json:"rule_id"`
			Group  string `json:"group"`
			Events []struct {
				Message string `json:"message"`
			} `json:"events"`
		} `json:"alerts"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("decode tool output: %v\n%s", err, text)
	}
	if out.Count != 1 || len(out.Alerts) != 1 || out.Alerts[0].RuleID != "sudo-not-in-sudoers" || out.Alerts[0].Group != "host=web01 user=alice" {
		t.Fatalf("want one sudo alert for alice, got %s", text)
	}
	if len(out.Alerts[0].Events) != 1 || !strings.Contains(out.Alerts[0].Events[0].Message, "NOT in sudoers") {
		t.Fatalf("the alert must carry the line that caused it, got %s", text)
	}
}

func TestGetAlertsIsEmptyForNormalActivity(t *testing.T) {
	text, isErr := callTool(t, alertDB(t, mcpAllowed), "get_alerts", map[string]interface{}{"status": "all"})
	if isErr || !strings.Contains(text, `"count": 0`) && !strings.Contains(text, `"count":0`) {
		t.Fatalf("want zero alerts, got %s", text)
	}
}

func TestGetAlertsRejectsAnUnknownStatus(t *testing.T) {
	text, isErr := callTool(t, alertDB(t, mcpAllowed), "get_alerts", map[string]interface{}{"status": "closed"})
	if !isErr || !strings.Contains(text, "open, acknowledged or all") {
		t.Fatalf("want a status error, got isError=%v %s", isErr, text)
	}
}
