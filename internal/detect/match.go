package detect

import (
	"slices"
	"strings"

	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

func (r Rule) Matches(ev logparse.Event) bool {
	if !r.Match.matches(ev) || anyBlock(r.NoneOf, ev) {
		return false
	}
	for _, block := range r.AllOf {
		if !block.matches(ev) {
			return false
		}
	}
	if len(r.AnyOf) > 0 && !anyBlock(r.AnyOf, ev) {
		return false
	}
	return r.Not.IsEmpty() || !r.Not.matches(ev)
}

func anyBlock(blocks []Match, ev logparse.Event) bool {
	for _, block := range blocks {
		if block.matches(ev) {
			return true
		}
	}
	return false
}

func (m Match) matches(ev logparse.Event) bool {
	return anyInt(m.ClassUID, ev.ClassUID) &&
		anyInt(m.StatusID, ev.StatusID) &&
		m.Process.matches(ev.ProcessName) &&
		m.User.matches(ev.Username) &&
		m.Host.matches(ev.Host) &&
		m.SourceIP.matches(ev.SourceIP) &&
		m.CommandLine.matches(ev.CommandLine) &&
		containsAny(m.MessageContains, ev.Message) &&
		m.parsedMatches(ev.Parsed)
}

func (m Match) parsedMatches(parsed map[string]string) bool {
	for key, wanted := range m.Parsed {
		if !wanted.matches(parsed[key]) {
			return false
		}
	}
	return true
}

func anyInt(wanted Ints, got int) bool {
	return len(wanted) == 0 || slices.Contains(wanted, got)
}

func containsAny(wanted Strings, text string) bool {
	if len(wanted) == 0 {
		return true
	}
	for _, part := range wanted {
		if strings.Contains(text, part) {
			return true
		}
	}
	return false
}

func fieldValue(ev logparse.Event, field string) string {
	if name, parsed := strings.CutPrefix(field, "parsed."); parsed {
		return ev.Parsed[name]
	}
	switch field {
	case "agent_id":
		return ev.AgentID
	case "host":
		return ev.Host
	case "process":
		return ev.ProcessName
	case "source_ip":
		return ev.SourceIP
	case "user":
		return ev.Username
	default:
		return ""
	}
}

func (r Rule) groupFields() []string {
	if len(r.GroupBy) == 0 {
		return []string{"host"}
	}
	return r.GroupBy
}

func (r Rule) groupOf(ev logparse.Event) map[string]string {
	group := make(map[string]string, len(r.groupFields()))
	for _, field := range r.groupFields() {
		group[field] = fieldValue(ev, field)
	}
	return group
}

func groupKey(fields []string, group map[string]string) string {
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		parts = append(parts, field+"="+group[field])
	}
	return strings.Join(parts, " ")
}
