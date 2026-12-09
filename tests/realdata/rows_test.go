package realdata_test

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

var rowColumns = []string{
	"timestamp", "host", "agent_id", "severity_id", "class_uid", "status_id",
	"message", "raw_log", "username", "source_ip", "target_ip", "source_port",
	"target_port", "protocol", "process_name", "process_id", "command_line", "parsed_data",
}

func storedRow(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	values := make([]sql.NullString, len(rowColumns))
	dest := make([]interface{}, len(values))
	for i := range values {
		dest[i] = &values[i]
	}
	query := "SELECT " + joinColumns() + " FROM log_events"
	if err := db.QueryRowContext(t.Context(), query).Scan(dest...); err != nil {
		t.Fatalf("read stored row: %v", err)
	}
	row := make(map[string]string, len(rowColumns))
	for i, name := range rowColumns {
		row[name] = values[i].String
	}
	row["timestamp"] = normalizeTime(t, row["timestamp"])
	expandParsed(t, row)
	return row
}

func joinColumns() string {
	out := ""
	for i, name := range rowColumns {
		if i > 0 {
			out += ", "
		}
		out += name
	}
	return out
}

func normalizeTime(t *testing.T, stored string) string {
	t.Helper()
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999 -0700 MST"} {
		if ts, err := time.Parse(layout, stored); err == nil {
			return ts.UTC().Format(time.RFC3339Nano)
		}
	}
	t.Fatalf("unrecognized stored timestamp %q", stored)
	return ""
}

func expandParsed(t *testing.T, row map[string]string) {
	t.Helper()
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(row["parsed_data"]), &parsed); err != nil {
		t.Fatalf("decode parsed_data %q: %v", row["parsed_data"], err)
	}
	for key, value := range parsed {
		row["parsed."+key] = fmt.Sprint(value)
	}
}
