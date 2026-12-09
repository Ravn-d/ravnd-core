package main

import (
	"context"
	"fmt"
	"regexp"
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
	sqlQuery, args := e.buildSQLQuery(query, limit, startTimestamp)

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

func (e *QueryExecutor) buildSQLQuery(logqlQuery string, limit int, startTime time.Time) (string, []interface{}) {
	var conditions []string
	var args []interface{}
	argIdx := 1

	conditions = append(conditions, fmt.Sprintf("timestamp >= $%d", argIdx))
	args = append(args, startTime)
	argIdx++

	labelMatch := regexp.MustCompile(`\{([^}]+)\}`)
	if matches := labelMatch.FindStringSubmatch(logqlQuery); len(matches) > 1 {
		labelPart := matches[1]
		labelPairs := strings.Split(labelPart, ",")

		for _, pair := range labelPairs {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}

			var field, op, value string
			if strings.Contains(pair, "=~") {
				parts := strings.SplitN(pair, "=~", 2)
				field = strings.TrimSpace(parts[0])
				value = strings.Trim(strings.TrimSpace(parts[1]), "\"'")
				op = "LIKE"
				value = "%" + value + "%"
			} else if strings.Contains(pair, "!=") {
				parts := strings.SplitN(pair, "!=", 2)
				field = strings.TrimSpace(parts[0])
				value = strings.Trim(strings.TrimSpace(parts[1]), "\"'")
				op = "!="
			} else if strings.Contains(pair, "=") {
				parts := strings.SplitN(pair, "=", 2)
				field = strings.TrimSpace(parts[0])
				value = strings.Trim(strings.TrimSpace(parts[1]), "\"'")
				op = "="
			} else {
				continue
			}

			dbField := mapLogQLFieldToSQL(field)
			conditions = append(conditions, fmt.Sprintf("%s %s $%d", dbField, op, argIdx))
			args = append(args, value)
			argIdx++
		}
	}

	pipeMatch := regexp.MustCompile(`\|[=~]\s*"([^"]+)"`)
	if matches := pipeMatch.FindStringSubmatch(logqlQuery); len(matches) > 1 {
		pattern := matches[1]
		conditions = append(conditions, fmt.Sprintf("message LIKE $%d", argIdx))
		args = append(args, "%"+pattern+"%")
		argIdx++
	}

	whereClause := ""
	if len(conditions) > 0 {
		whereClause = "WHERE " + strings.Join(conditions, " AND ")
	}

	query := fmt.Sprintf(`
		SELECT id, timestamp, source, severity, event_type, message, username, source_ip, risk_score
		FROM log_events
		%s
		ORDER BY timestamp DESC
		LIMIT $%d
	`, whereClause, argIdx)

	args = append(args, limit)

	return query, args
}

func mapLogQLFieldToSQL(field string) string {
	fieldMap := map[string]string{
		"level":        "severity",
		"severity":     "severity",
		"source":       "source",
		"host":         "source",
		"hostname":     "source",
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

	if mapped, ok := fieldMap[field]; ok {
		return mapped
	}
	return field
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
