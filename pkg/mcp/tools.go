package mcp

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

type Tools struct {
	db       *sql.DB
	readOnly bool
	security *SecurityMiddleware
}

func NewTools(db *sql.DB, readOnly bool, security *SecurityMiddleware) *Tools {
	return &Tools{db: db, readOnly: readOnly, security: security}
}

func (t *Tools) RegisterAll(handler *Handler) {
	wrap := func(name string, fn ToolFunc) ToolFunc {
		if t.security != nil {
			return t.security.WrapToolFunc(name, fn)
		}
		return fn
	}

	handler.RegisterTool(t.searchLogsTool(), wrap("search_logs", t.searchLogs))
	handler.RegisterTool(t.getErrorRateTool(), wrap("get_error_rate", t.getErrorRate))
	handler.RegisterTool(t.getLogStatsTool(), wrap("get_log_stats", t.getLogStats))
	handler.RegisterTool(t.scanPIITool(), wrap("scan_pii", t.scanPII))
	handler.RegisterTool(t.getTopSourcesTool(), wrap("get_top_sources", t.getTopSources))
	handler.RegisterTool(t.getSeverityTrendTool(), wrap("get_severity_trend", t.getSeverityTrend))
	handler.RegisterTool(t.getAlertsTool(), wrap("get_alerts", t.getAlerts))
}

var piiPatterns = map[string]*regexp.Regexp{
	"email":       regexp.MustCompile(`[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}`),
	"ssn":         regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	"credit_card": regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`),
	"phone":       regexp.MustCompile(`\b\d{3}[-.]?\d{3}[-.]?\d{4}\b`),
}

func jsonResult(v any) ToolsCallResult {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return ErrorResult(fmt.Sprintf("encode result: %v", err))
	}
	return ToolsCallResult{Content: []Content{TextContent(string(data))}}
}

func stringArg(args map[string]interface{}, name, def string) string {
	if v, ok := args[name].(string); ok {
		return v
	}
	return def
}

func intArg(args map[string]interface{}, name string, def int) int {
	if v, ok := args[name].(float64); ok {
		return int(v)
	}
	return def
}

func timeRangeArg(args map[string]interface{}, def string) (string, time.Duration, error) {
	timeRange := stringArg(args, "time_range", def)
	duration, err := parseDuration(timeRange)
	if err != nil {
		return timeRange, 0, fmt.Errorf("invalid time_range: %w", err)
	}
	return timeRange, duration, nil
}

func (t *Tools) queryInt(ctx context.Context, query string, args ...interface{}) (int64, error) {
	var n int64
	if err := t.db.QueryRowContext(ctx, query, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("query %q: %w", query, err)
	}
	return n, nil
}

func (t *Tools) queryString(ctx context.Context, query string) (string, error) {
	var s sql.NullString
	if err := t.db.QueryRowContext(ctx, query).Scan(&s); err != nil {
		return "", fmt.Errorf("query %q: %w", query, err)
	}
	return s.String, nil
}

func (t *Tools) eachRow(ctx context.Context, scan func(*sql.Rows) error, query string, args ...interface{}) (err error) {
	rows, err := t.db.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("query failed: %w", err)
	}
	defer closer.Join(&err, rows, "rows")
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate rows: %w", err)
	}
	return nil
}

func (t *Tools) queryCounts(ctx context.Context, query string, args ...interface{}) (map[string]int64, error) {
	counts := make(map[string]int64)
	err := t.eachRow(ctx, func(rows *sql.Rows) error {
		var key string
		var count int64
		if err := rows.Scan(&key, &count); err != nil {
			return fmt.Errorf("scan count row: %w", err)
		}
		counts[key] = count
		return nil
	}, query, args...)
	return counts, err
}

func scanRowMap(rows *sql.Rows, columns []string) (map[string]interface{}, error) {
	values := make([]interface{}, len(columns))
	valuePtrs := make([]interface{}, len(columns))
	for i := range values {
		valuePtrs[i] = &values[i]
	}
	if err := rows.Scan(valuePtrs...); err != nil {
		return nil, fmt.Errorf("scan row: %w", err)
	}
	row := make(map[string]interface{}, len(columns))
	for i, col := range columns {
		row[col] = values[i]
	}
	return row, nil
}

func (t *Tools) searchLogs(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	query := stringArg(args, "query", "")
	if query == "" {
		return ErrorResult("query parameter is required")
	}
	limit := intArg(args, "limit", 100)
	timeRange, duration, err := timeRangeArg(args, "24h")
	if err != nil {
		return ErrorResult(err.Error())
	}

	sqlQuery, sqlArgs, err := buildSearchQuery(query, limit, time.Now().Add(-duration))
	if err != nil {
		return ErrorResult(fmt.Sprintf("invalid query: %v", err))
	}

	var results []map[string]interface{}
	var columns []string
	err = t.eachRow(ctx, func(rows *sql.Rows) error {
		if columns == nil {
			cols, err := rows.Columns()
			if err != nil {
				return fmt.Errorf("read columns: %w", err)
			}
			columns = cols
		}
		row, err := scanRowMap(rows, columns)
		if err != nil {
			return err
		}
		results = append(results, row)
		return nil
	}, sqlQuery, sqlArgs...)
	if err != nil {
		return ErrorResult(err.Error())
	}

	return jsonResult(map[string]interface{}{
		"count":      len(results),
		"time_range": timeRange,
		"query":      query,
		"results":    results,
	})
}

type errorRateCounts struct {
	total, errors, warnings int64
}

func (t *Tools) countErrorRate(ctx context.Context, since time.Time, service string) (errorRateCounts, error) {
	baseQuery := "SELECT COUNT(*) FROM log_events WHERE timestamp >= ?"
	errorQuery := baseQuery + " AND severity IN ('error', 'ERROR', 'critical', 'CRITICAL')"
	warnQuery := baseQuery + " AND severity IN ('warn', 'WARN', 'warning', 'WARNING')"
	queryArgs := []interface{}{since}
	if service != "" {
		baseQuery += " AND source = ?"
		errorQuery += " AND source = ?"
		warnQuery += " AND source = ?"
		queryArgs = append(queryArgs, service)
	}

	var c errorRateCounts
	var err error
	if c.total, err = t.queryInt(ctx, baseQuery, queryArgs...); err != nil {
		return c, err
	}
	if c.errors, err = t.queryInt(ctx, errorQuery, queryArgs...); err != nil {
		return c, err
	}
	if c.warnings, err = t.queryInt(ctx, warnQuery, queryArgs...); err != nil {
		return c, err
	}
	return c, nil
}

func (t *Tools) getErrorRate(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	timeRange, duration, err := timeRangeArg(args, "1h")
	if err != nil {
		return ErrorResult(err.Error())
	}
	if duration <= 0 {
		return ErrorResult("invalid time_range: must be positive")
	}
	service := stringArg(args, "service", "")

	c, err := t.countErrorRate(ctx, time.Now().Add(-duration), service)
	if err != nil {
		return ErrorResult(err.Error())
	}

	errorRate := float64(0)
	if c.total > 0 {
		errorRate = float64(c.errors) / float64(c.total) * 100
	}

	result := map[string]interface{}{
		"time_range":        timeRange,
		"total_logs":        c.total,
		"error_count":       c.errors,
		"warning_count":     c.warnings,
		"error_rate_pct":    fmt.Sprintf("%.2f", errorRate),
		"errors_per_minute": fmt.Sprintf("%.2f", float64(c.errors)/duration.Minutes()),
	}
	if service != "" {
		result["service"] = service
	}
	return jsonResult(result)
}

func (t *Tools) getLogStats(ctx context.Context, _ map[string]interface{}) ToolsCallResult {
	total, err := t.queryInt(ctx, "SELECT COUNT(*) FROM log_events")
	if err != nil {
		return ErrorResult(err.Error())
	}
	oldest, err := t.queryString(ctx, "SELECT MIN(timestamp) FROM log_events")
	if err != nil {
		return ErrorResult(err.Error())
	}
	newest, err := t.queryString(ctx, "SELECT MAX(timestamp) FROM log_events")
	if err != nil {
		return ErrorResult(err.Error())
	}
	severityCounts, err := t.queryCounts(ctx, "SELECT severity, COUNT(*) FROM log_events GROUP BY severity")
	if err != nil {
		return ErrorResult(err.Error())
	}
	sourceCounts, err := t.queryCounts(ctx, "SELECT source, COUNT(*) FROM log_events GROUP BY source ORDER BY COUNT(*) DESC LIMIT 10")
	if err != nil {
		return ErrorResult(err.Error())
	}

	return jsonResult(map[string]interface{}{
		"total_logs":       total,
		"oldest_timestamp": oldest,
		"newest_timestamp": newest,
		"by_severity":      severityCounts,
		"top_sources":      sourceCounts,
	})
}

func (t *Tools) scanPII(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	sampleSize := intArg(args, "sample_size", 1000)

	findings := make(map[string][]string)
	scanned := 0
	err := t.eachRow(ctx, func(rows *sql.Rows) error {
		var id, message string
		if err := rows.Scan(&id, &message); err != nil {
			return fmt.Errorf("scan log row: %w", err)
		}
		scanned++
		for piiType, pattern := range piiPatterns {
			if pattern.MatchString(message) {
				findings[piiType] = append(findings[piiType], id)
			}
		}
		return nil
	}, "SELECT id, message FROM log_events ORDER BY timestamp DESC LIMIT ?", sampleSize)
	if err != nil {
		return ErrorResult(err.Error())
	}

	summary := make(map[string]int, len(findings))
	for piiType, ids := range findings {
		summary[piiType] = len(ids)
	}

	return jsonResult(map[string]interface{}{
		"scanned_logs": scanned,
		"findings":     summary,
		"sample_ids":   findings,
	})
}

func (t *Tools) getTopSources(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	limit := intArg(args, "limit", 10)
	timeRange, duration, err := timeRangeArg(args, "24h")
	if err != nil {
		return ErrorResult(err.Error())
	}

	var sources []map[string]interface{}
	err = t.eachRow(ctx, func(rows *sql.Rows) error {
		var source string
		var count int64
		if err := rows.Scan(&source, &count); err != nil {
			return fmt.Errorf("scan source row: %w", err)
		}
		sources = append(sources, map[string]interface{}{"source": source, "count": count})
		return nil
	}, "SELECT source, COUNT(*) as count FROM log_events WHERE timestamp >= ? GROUP BY source ORDER BY count DESC LIMIT ?",
		time.Now().Add(-duration), limit)
	if err != nil {
		return ErrorResult(err.Error())
	}

	return jsonResult(map[string]interface{}{
		"time_range": timeRange,
		"sources":    sources,
	})
}

func (t *Tools) getSeverityTrend(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	timeRange, duration, err := timeRangeArg(args, "24h")
	if err != nil {
		return ErrorResult(err.Error())
	}
	bucket := stringArg(args, "bucket", "hour")
	timeFormat := "%Y-%m-%d %H:00"
	if bucket == "day" {
		timeFormat = "%Y-%m-%d"
	}

	buckets := make(map[string]map[string]int64)
	err = t.eachRow(ctx, func(rows *sql.Rows) error {
		var b, sev string
		var count int64
		if err := rows.Scan(&b, &sev, &count); err != nil {
			return fmt.Errorf("scan trend row: %w", err)
		}
		if buckets[b] == nil {
			buckets[b] = make(map[string]int64)
		}
		buckets[b][sev] = count
		return nil
	}, fmt.Sprintf("SELECT strftime('%s', timestamp) as bucket, severity, COUNT(*) FROM log_events WHERE timestamp >= ? GROUP BY bucket, severity ORDER BY bucket", timeFormat),
		time.Now().Add(-duration))
	if err != nil {
		return ErrorResult(err.Error())
	}

	return jsonResult(map[string]interface{}{
		"time_range": timeRange,
		"bucket":     bucket,
		"trend":      buckets,
	})
}
