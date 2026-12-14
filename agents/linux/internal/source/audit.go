package source

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

var auditEventID = regexp.MustCompile(`msg=audit\(([0-9.]+:\d+)\)`)

const (
	auditLinesPerEvent = 8
	auditMinLines      = 1000
	auditSettle        = time.Second
)

type auditHold struct {
	inode uint64
	start int64
	end   int64
	since time.Time
}

type Audit struct {
	*File
	host string
	held auditHold
}

type auditGroup struct {
	id    string
	lines []Record
}

func NewAudit(path, stateDir string, fromStart bool) (*Audit, error) {
	file, err := NewFile(path, "auditd", stateDir, fromStart)
	if err != nil {
		return nil, err
	}
	host, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("read the host name: %w", err)
	}
	return &Audit{File: file, host: host}, nil

}

func (a *Audit) Name() string {
	return "auditd:" + a.path
}

func groupAudit(lines []Record) []auditGroup {
	var groups []auditGroup
	for _, line := range lines {
		id := ""
		if m := auditEventID.FindStringSubmatch(line.Message); m != nil {
			id = m[1]
		}
		if n := len(groups); n > 0 && id != "" && groups[n-1].id == id {
			groups[n-1].lines = append(groups[n-1].lines, line)
			continue
		}
		groups = append(groups, auditGroup{id: id, lines: []Record{line}})
	}
	return groups
}

func (a *Audit) join(g auditGroup) Record {
	node, _ := splitNode(g.lines[0].Message)
	if node == "" {
		node = "node=" + a.host
	}
	run := false
	for _, line := range g.lines {
		_, body := splitNode(line.Message)
		run = run || strings.HasPrefix(body, "type=EXECVE ")
	}
	parts := []string{node}
	for _, line := range g.lines {
		_, body := splitNode(line.Message)
		if run && (strings.HasPrefix(body, "type=PATH ") || strings.HasPrefix(body, "type=PROCTITLE ")) {
			continue
		}
		parts = append(parts, body)
	}
	joined := g.lines[0]
	joined.Message = strings.Join(parts, " ")
	return joined
}

func splitNode(line string) (string, string) {
	if !strings.HasPrefix(line, "node=") {
		return "", line
	}
	node, body, _ := strings.Cut(line, " ")
	return node, body
}

func (a *Audit) Read(room int) ([]Record, error) {
	limit := max(room*auditLinesPerEvent, auditMinLines)
	lines, err := a.File.Read(limit)
	groups := groupAudit(lines)
	ready := min(a.complete(groups, len(lines) == limit), room)
	if ready < len(groups) {
		a.pending = groups[ready].lines[0].start
	}
	records := make([]Record, 0, ready)
	for _, g := range groups[:ready] {
		records = append(records, a.join(g))
	}
	return records, err
}

func (a *Audit) complete(groups []auditGroup, full bool) int {
	if len(groups) == 0 {
		return 0
	}
	last := len(groups) - 1
	if full && last == 0 {
		return 1
	}
	hold := auditHold{inode: a.inode, start: groups[last].lines[0].start, end: a.pending, since: a.now()}
	if !hold.same(a.held) {
		a.held = hold
		return last
	}
	if full || hold.since.Sub(a.held.since) < auditSettle {
		return last
	}
	a.held = auditHold{}
	return len(groups)
}

func (h auditHold) same(other auditHold) bool {
	return h.inode == other.inode && h.start == other.start && h.end == other.end
}
