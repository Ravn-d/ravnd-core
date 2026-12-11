package notify

import (
	"fmt"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const (
	EvidenceLines = 5
	messageTime   = "2006-01-02 15:04:05 MST"
	lineTime      = "15:04:05"
)

type Message struct {
	AlertID    string    `json:"alert_id"`
	RuleID     string    `json:"rule_id"`
	Title      string    `json:"title"`
	Severity   string    `json:"severity"`
	Group      string    `json:"group"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	EventCount int       `json:"event_count"`
	Lines      []string  `json:"lines"`
	Note       string    `json:"note,omitempty"`
}

func NewMessage(alert detect.AlertWithEvents) Message {
	lines := make([]string, 0, len(alert.Events))
	for _, event := range alert.Events {
		lines = append(lines, evidenceLine(event))
	}
	return Message{
		AlertID: alert.ID, RuleID: alert.RuleID, Title: alert.Title, Severity: alert.Severity, Group: alert.Group,
		FirstSeen: alert.FirstSeen.UTC(), LastSeen: alert.LastSeen.UTC(), EventCount: alert.EventCount, Lines: lines,
	}
}

func evidenceLine(event detect.AlertEvent) string {
	line := event.Timestamp.UTC().Format(lineTime)
	if event.Host != "" {
		line += " " + event.Host
	}
	return line + " " + event.Message
}

func TestMessage(now time.Time) Message {
	return Message{
		Title: "Test message from ravnd", Severity: "info", FirstSeen: now.UTC(), LastSeen: now.UTC(),
		Lines: []string{},
		Note:  "This is a test. If you can read it, ravnd can send alerts to this place.",
	}
}

func (m Message) WithoutLines() Message {
	m.Lines = []string{}
	return m
}

func (m Message) Subject() string {
	return fmt.Sprintf("[ravnd] %s: %s", m.Severity, m.Title)
}

func (m Message) Text() string {
	var b strings.Builder
	b.WriteString(m.Title + "\n")
	if m.Note != "" {
		b.WriteString(m.Note + "\n")
		return b.String()
	}
	b.WriteString("Severity: " + m.Severity + "\n")
	if m.Group != "" {
		b.WriteString("Where: " + m.Group + "\n")
	}
	b.WriteString(m.span() + "\n")
	if len(m.Lines) > 0 {
		b.WriteString("\nFirst log lines:\n")
		for _, line := range m.Lines {
			b.WriteString("  " + line + "\n")
		}
	}
	b.WriteString("\nSee it on the server: sudo ravnd alerts show " + m.AlertID + "\n")
	return b.String()
}

func (m Message) span() string {
	events := "events"
	if m.EventCount == 1 {
		events = "event"
	}
	if m.FirstSeen.Equal(m.LastSeen) {
		return fmt.Sprintf("%d %s at %s", m.EventCount, events, m.FirstSeen.Format(messageTime))
	}
	return fmt.Sprintf("%d %s, from %s to %s", m.EventCount, events, m.FirstSeen.Format(messageTime), m.LastSeen.Format(messageTime))
}
