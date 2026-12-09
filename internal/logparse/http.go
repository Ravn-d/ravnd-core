package logparse

import (
	"regexp"
	"strconv"
	"time"
)

var nginxCombined = regexp.MustCompile(`^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (\S+) (\S+)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?`)

const nginxTimeLayout = "02/Jan/2006:15:04:05 -0700"

type httpRequest struct {
	method    string
	path      string
	version   string
	status    string
	bytes     string
	userAgent string
}

func httpSeverity(status string) int {
	code, err := strconv.Atoi(status)
	if err == nil && code >= 500 && code <= 599 {
		return SeverityMedium
	}
	return SeverityInformational
}

func applyHTTP(ev *Event, req httpRequest) {
	ev.ClassUID = ClassHTTPActivity
	ev.SeverityID = httpSeverity(req.status)
	setParsed(ev, "method", req.method)
	setParsed(ev, "path", req.path)
	setParsed(ev, "http_version", req.version)
	setParsed(ev, "status", req.status)
	setParsed(ev, "bytes", req.bytes)
	setParsed(ev, "user_agent", req.userAgent)
}

func setParsed(ev *Event, key, value string) {
	if value != "" && value != "-" {
		ev.Parsed[key] = value
	}
}

func parseNginx(line string, _ context, ev *Event) bool {
	m := nginxCombined.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	ts, err := time.Parse(nginxTimeLayout, m[3])
	if err != nil {
		return false
	}
	ev.Timestamp = ts.UTC()
	ev.SourceIP = m[1]
	if m[2] != "-" {
		ev.Username = m[2]
	}
	applyHTTP(ev, httpRequest{method: m[4], path: m[5], version: m[6], status: m[7], bytes: m[8], userAgent: m[10]})
	setParsed(ev, "referrer", m[9])
	return true
}
