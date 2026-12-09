package mcp

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

var (
	labelMatcher = regexp.MustCompile(`\{([^}]+)\}`)
	pipeMatcher  = regexp.MustCompile(`\|[=~]\s*"([^"]+)"`)
)

var logFieldColumns = map[string]string{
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

func mapField(field string) (string, bool) {
	column, ok := logFieldColumns[field]
	return column, ok
}

type labelMatch struct {
	column string
	op     string
	value  string
}

func splitLabel(pair, sep string) (string, string) {
	parts := strings.SplitN(pair, sep, 2)
	field := strings.TrimSpace(parts[0])
	value := ""
	if len(parts) == 2 {
		value = strings.Trim(strings.TrimSpace(parts[1]), "\"'")
	}
	return field, value
}

func parseLabel(pair string) (labelMatch, bool, error) {
	var field, op, value string
	switch {
	case strings.Contains(pair, "=~"):
		field, value = splitLabel(pair, "=~")
		op, value = "LIKE", "%"+value+"%"
	case strings.Contains(pair, "!="):
		field, value = splitLabel(pair, "!=")
		op = "!="
	case strings.Contains(pair, "="):
		field, value = splitLabel(pair, "=")
		op = "="
	default:
		return labelMatch{}, false, nil
	}
	column, ok := mapField(field)
	if !ok {
		return labelMatch{}, false, fmt.Errorf("unknown label %q", field)
	}
	return labelMatch{column: column, op: op, value: value}, true, nil
}

func buildSearchQuery(logqlQuery string, limit int, startTime time.Time) (string, []interface{}, error) {
	conditions := []string{"timestamp >= ?"}
	args := []interface{}{startTime}

	if matches := labelMatcher.FindStringSubmatch(logqlQuery); len(matches) > 1 {
		for _, pair := range strings.Split(matches[1], ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			m, ok, err := parseLabel(pair)
			if err != nil {
				return "", nil, err
			}
			if !ok {
				continue
			}
			conditions = append(conditions, fmt.Sprintf("%s %s ?", m.column, m.op))
			args = append(args, m.value)
		}
	}

	if matches := pipeMatcher.FindStringSubmatch(logqlQuery); len(matches) > 1 {
		conditions = append(conditions, "message LIKE ?")
		args = append(args, "%"+matches[1]+"%")
	}

	query := fmt.Sprintf(`
		SELECT id, timestamp, source, severity, event_type, message, username, source_ip, risk_score
		FROM log_events
		WHERE %s
		ORDER BY timestamp DESC
		LIMIT ?
	`, strings.Join(conditions, " AND "))

	return query, append(args, limit), nil
}

func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 24 * time.Hour, nil
	}

	units := []struct {
		suffix string
		unit   time.Duration
	}{
		{"d", 24 * time.Hour},
		{"w", 7 * 24 * time.Hour},
	}
	for _, u := range units {
		if !strings.HasSuffix(s, u.suffix) {
			continue
		}
		var n int
		if _, err := fmt.Sscanf(strings.TrimSuffix(s, u.suffix), "%d", &n); err != nil {
			return 0, fmt.Errorf("parse duration %q: %w", s, err)
		}
		return time.Duration(n) * u.unit, nil
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("parse duration %q: %w", s, err)
	}
	return d, nil
}
