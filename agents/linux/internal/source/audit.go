package source

import (
	"fmt"
	"os"
	"os/user"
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

const auditMaxArg = 1024

var (
	auditPiece   = regexp.MustCompile(`^a\d+\[(\d+)\]=`)
	auditUserIDs = regexp.MustCompile(` (auid|uid|euid)=(\d+)`)
)

var auditExecCalls = []string{
	"arch=c000003e syscall=59 ",
	"arch=c00000b7 syscall=221 ",
	"arch=40000028 syscall=11 ",
	"arch=40000003 syscall=11 ",
}

type auditHold struct {
	inode uint64
	start int64
	end   int64
	since time.Time
}

type Audit struct {
	*File
	host  string
	held  auditHold
	names map[string]string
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
	return &Audit{File: file, host: host, names: map[string]string{}}, nil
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
		parts = append(parts, a.shape(body))
	}
	joined := g.lines[0]
	joined.Message = strings.Join(parts, " ")
	return joined
}

func (a *Audit) shape(body string) string {
	switch {
	case strings.HasPrefix(body, "type=EXECVE "):
		return shortenExec(body)
	case strings.HasPrefix(body, "type=SYSCALL "):
		return a.addNames(body)
	}
	return body
}

func (a *Audit) addNames(body string) string {
	if strings.Contains(body, ` UID="`) {
		return body
	}
	for _, m := range auditUserIDs.FindAllStringSubmatch(body, -1) {
		if name := a.userName(m[2]); name != "" {
			body += " " + strings.ToUpper(m[1]) + `="` + name + `"`
		}
	}
	return body
}

func (a *Audit) userName(id string) string {
	if name, ok := a.names[id]; ok {
		return name
	}
	found, err := user.LookupId(id)
	if err != nil {
		return ""
	}
	a.names[id] = found.Username
	return found.Username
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
		if missingProgram(g) {
			continue
		}
		records = append(records, a.join(g))
	}
	return records, err
}

func missingProgram(g auditGroup) bool {
	for _, line := range g.lines {
		_, body := splitNode(line.Message)
		if !strings.HasPrefix(body, "type=SYSCALL ") {
			continue
		}
		for _, call := range auditExecCalls {
			if strings.Contains(body, call+"success=no exit=-2 ") {
				return true
			}
		}
	}
	return false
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

func shortenExec(body string) string {
	tokens := strings.Fields(strings.TrimRight(body, "\x1d"))
	kept := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if m := auditPiece.FindStringSubmatch(token); m != nil && m[1] != "0" {
			continue
		}
		kept = append(kept, shortenArg(token))
	}
	return strings.Join(kept, " ")
}

func shortenArg(token string) string {
	key, value, ok := strings.Cut(token, "=")
	if !ok || !strings.HasPrefix(key, "a") {
		return token
	}
	if strings.HasPrefix(value, `"`) {
		if len(value) <= auditMaxArg+2 {
			return token
		}
		return key + "=" + value[:auditMaxArg+1] + `..."`
	}
	if len(value) <= 2*auditMaxArg {
		return token
	}
	return key + "=" + value[:2*auditMaxArg] + "2E2E2E"
}
