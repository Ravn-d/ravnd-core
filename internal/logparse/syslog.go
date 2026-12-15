package logparse

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	rfc5424Header = regexp.MustCompile(`^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\]) ?(.*)$`)
	rfc3164Header = regexp.MustCompile(`^(?:<(\d{1,3})>)?([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$`)
	rfc3339Header = regexp.MustCompile(`^(?:<(\d{1,3})>)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (\S+) ([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$`)
)

const (
	rfc3164Layout  = "Jan _2 15:04:05"
	rolloverWindow = 30 * 24 * time.Hour
	utf8BOM        = "\xef\xbb\xbf"
)

var syslogSeverity = [8]int{
	SeverityFatal,
	SeverityCritical,
	SeverityCritical,
	SeverityHigh,
	SeverityMedium,
	SeverityLow,
	SeverityInformational,
	SeverityInformational,
}

type syslogHeader struct {
	priority string
	host     string
	app      string
	pid      string
	message  string
}

func parseSyslog(line string, ctx context, ev *Event) bool {
	if m := rfc5424Header.FindStringSubmatch(line); m != nil {
		return applyStamped(ev, m[2], syslogHeader{priority: m[1], host: m[3], app: m[4], pid: m[5], message: m[8]})
	}
	if m := rfc3339Header.FindStringSubmatch(line); m != nil {
		return applyStamped(ev, m[2], syslogHeader{priority: m[1], host: m[3], app: m[4], pid: m[5], message: m[6]})
	}
	if m := rfc3164Header.FindStringSubmatch(line); m != nil {
		ts, ambiguous, err := rfc3164Time(m[2], ctx)
		if err != nil {
			return false
		}
		ev.Timestamp = ts.UTC()
		if ambiguous {
			ev.Parsed["time_ambiguous"] = "true"
		}
		applySyslog(ev, syslogHeader{priority: m[1], host: m[3], app: m[4], pid: m[5], message: m[6]})
		return true
	}
	return false
}

func applyStamped(ev *Event, stamp string, h syslogHeader) bool {
	ts, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return false
	}
	ev.Timestamp = ts.UTC()
	applySyslog(ev, h)
	return true
}

func applySyslog(ev *Event, h syslogHeader) {
	ev.Host = nilValue(h.host)
	ev.ProcessName = nilValue(h.app)
	ev.Message = strings.TrimPrefix(h.message, utf8BOM)
	if pid, err := strconv.Atoi(h.pid); err == nil {
		ev.ProcessID = pid
	}
	if pri, err := strconv.Atoi(h.priority); err == nil && pri >= 0 && pri <= 191 {
		ev.SeverityID = syslogSeverity[pri%8]
	}
	classifyProgram(ev, ev.ProcessName, ev.Message)
}

func nilValue(v string) string {
	if v == "-" {
		return ""
	}
	return v
}

func rfc3164Time(stamp string, ctx context) (time.Time, bool, error) {
	received := ctx.receivedAt.In(ctx.location)
	parsed, err := time.ParseInLocation(rfc3164Layout, stamp, ctx.location)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("parse syslog time %q: %w", stamp, err)
	}
	ts := atYear(parsed, received.Year(), ctx.location)
	if ts.After(received.Add(rolloverWindow)) {
		ts = atYear(parsed, received.Year()-1, ctx.location)
	}
	return ts, isAmbiguous(ts, ctx.location), nil
}

func atYear(t time.Time, year int, loc *time.Location) time.Time {
	return time.Date(year, t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, loc)
}

func isAmbiguous(t time.Time, loc *time.Location) bool {
	return sameWallClock(t, t.Add(time.Hour).In(loc)) || sameWallClock(t, t.Add(-time.Hour).In(loc))
}

func sameWallClock(a, b time.Time) bool {
	return a.Hour() == b.Hour() && a.Minute() == b.Minute() && a.Day() == b.Day()
}
