package main

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/pkg/storage/sqlite"
)

type QueryExecutor struct {
	provider *sqlite.SQLiteProvider
}

func NewQueryExecutor(provider *sqlite.SQLiteProvider) *QueryExecutor {
	return &QueryExecutor{provider: provider}
}

type QueryResult struct {
	Columns []string                 `json:"columns"`
	Rows    []map[string]interface{} `json:"rows"`
	Stats   QueryStats               `json:"stats"`
}

type QueryStats struct {
	ExecutionTime time.Duration `json:"execution_time_ms"`
	ScannedRows   int64         `json:"scanned_rows"`
	ReturnedRows  int64         `json:"returned_rows"`
}

func (e *QueryExecutor) Execute(ctx context.Context, query string, limit int, timeRange string) (result *QueryResult, err error) {
	startTime := time.Now()

	duration, err := parseDuration(timeRange)
	if err != nil {
		return nil, fmt.Errorf("invalid time range: %w", err)
	}

	startTimestamp := time.Now().Add(-duration)
	sqlQuery, args, err := e.buildSQLQuery(query, limit, startTimestamp)
	if err != nil {
		return nil, fmt.Errorf("invalid query: %w", err)
	}

	rows, err := e.provider.GetDB().QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, fmt.Errorf("query execution failed: %w", err)
	}
	defer closer.Join(&err, rows, "query rows")

	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("failed to get columns: %w", err)
	}

	var results []map[string]interface{}
	var scannedRows int64

	for rows.Next() {
		scannedRows++
		values := make([]interface{}, len(columns))
		valuePtrs := make([]interface{}, len(columns))
		for i := range values {
			valuePtrs[i] = &values[i]
		}

		if err := rows.Scan(valuePtrs...); err != nil {
			return nil, fmt.Errorf("failed to scan row: %w", err)
		}

		row := make(map[string]interface{})
		for i, col := range columns {
			row[col] = values[i]
		}
		results = append(results, row)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate rows: %w", err)
	}

	return &QueryResult{
		Columns: columns,
		Rows:    results,
		Stats: QueryStats{
			ExecutionTime: time.Since(startTime),
			ScannedRows:   scannedRows,
			ReturnedRows:  int64(len(results)),
		},
	}, nil
}

var (
	labelMatch = regexp.MustCompile(`\{([^}]+)\}`)
	pipeMatch  = regexp.MustCompile(`\|[=~]\s*"([^"]+)"`)
)

var searchFields = map[string]string{
	"level":        "severity",
	"severity":     "severity",
	"source":       "source",
	"host":         "host",
	"hostname":     "host",
	"msg":          "message",
	"message":      "message",
	"user":         "username",
	"username":     "username",
	"user_id":      "user_id",
	"ip":           "source_ip",
	"source_ip":    "source_ip",
	"event_type":   "event_type",
	"risk_score":   "risk_score",
	"process":      "process_name",
	"process_name": "process_name",
}

type labelFilter struct {
	column string
	op     string
	value  string
}

var labelOperators = []struct {
	token    string
	sql      string
	contains bool
}{
	{token: "=~", sql: "LIKE", contains: true},
	{token: "!=", sql: "!=", contains: false},
	{token: "=", sql: "=", contains: false},
}

func (e *QueryExecutor) buildSQLQuery(logqlQuery string, limit int, startTime time.Time) (string, []interface{}, error) {
	conditions := []string{"timestamp >= ?"}
	args := []interface{}{startTime}

	filters, err := parseLabelFilters(logqlQuery)
	if err != nil {
		return "", nil, err
	}
	for _, f := range filters {
		conditions = append(conditions, f.column+" "+f.op+" ?")
		args = append(args, f.value)
	}

	if matches := pipeMatch.FindStringSubmatch(logqlQuery); len(matches) > 1 {
		conditions = append(conditions, "message LIKE ?")
		args = append(args, "%"+matches[1]+"%")
	}

	query := `
		SELECT id, timestamp, host, source, severity, event_type, message, username, source_ip, risk_score
		FROM log_events
		WHERE ` + strings.Join(conditions, " AND ") + `
		ORDER BY timestamp DESC
		LIMIT ?
	`
	args = append(args, limit)

	return query, args, nil
}

func parseLabelFilters(logqlQuery string) ([]labelFilter, error) {
	matches := labelMatch.FindStringSubmatch(logqlQuery)
	if len(matches) < 2 {
		return nil, nil
	}

	var filters []labelFilter
	for _, pair := range strings.Split(matches[1], ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		f, err := parseLabelFilter(pair)
		if err != nil {
			return nil, err
		}
		filters = append(filters, f)
	}
	return filters, nil
}

func parseLabelFilter(pair string) (labelFilter, error) {
	for _, op := range labelOperators {
		field, value, found := strings.Cut(pair, op.token)
		if !found {
			continue
		}
		field = strings.TrimSpace(field)
		column, known := searchFields[field]
		if !known {
			return labelFilter{}, fmt.Errorf("unknown field %q (known fields: %s)", field, knownSearchFields())
		}
		value = strings.Trim(strings.TrimSpace(value), "\"'")
		if op.contains {
			value = "%" + value + "%"
		}
		return labelFilter{column: column, op: op.sql, value: value}, nil
	}
	return labelFilter{}, fmt.Errorf("filter %q has no operator (use =, != or =~)", pair)
}

func knownSearchFields() string {
	names := make([]string, 0, len(searchFields))
	for name := range searchFields {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 24 * time.Hour, nil
	}

	if strings.HasSuffix(s, "d") {
		days := strings.TrimSuffix(s, "d")
		var d int
		if _, err := fmt.Sscanf(days, "%d", &d); err != nil {
			return 0, fmt.Errorf("parse days %q: %w", s, err)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}

	if strings.HasSuffix(s, "w") {
		weeks := strings.TrimSuffix(s, "w")
		var w int
		if _, err := fmt.Sscanf(weeks, "%d", &w); err != nil {
			return 0, fmt.Errorf("parse weeks %q: %w", s, err)
		}
		return time.Duration(w) * 7 * 24 * time.Hour, nil
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("parse duration %q: %w", s, err)
	}
	return d, nil
}
