package notify_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/notify"
)

func sample() detect.AlertWithEvents {
	first := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	return detect.AlertWithEvents{
		Alert: detect.Alert{
			ID: "8d6b77cf241b", RuleID: "ssh-brute-force", Title: "SSH brute force", Severity: "high",
			Group: "source_ip=203.0.113.7 host=web01", FirstSeen: first, LastSeen: first.Add(5 * time.Second), EventCount: 6,
		},
		Events: []detect.AlertEvent{
			{Timestamp: first, Host: "web01", Message: "Failed password for root from 203.0.113.7 port 4242 ssh2"},
			{Timestamp: first.Add(time.Second), Host: "web01", Message: "Failed password for root from 203.0.113.7 port 4243 ssh2"},
		},
	}
}

func TestMessageSaysWhatHappenedAndWhere(t *testing.T) {
	message := notify.NewMessage(sample())
	subject := message.Subject()
	for _, want := range []string{"ravnd", "high", "SSH brute force"} {
		if !strings.Contains(subject, want) {
			t.Errorf("subject %q lacks %q", subject, want)
		}
	}
	text := message.Text()
	for _, want := range []string{
		"SSH brute force", "high", "source_ip=203.0.113.7 host=web01", "6 events", "2026-12-07 10:00:00 UTC",
		"10:00:00 web01 Failed password for root from 203.0.113.7 port 4242 ssh2", "ravnd alerts show 8d6b77cf241b",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

func TestMessageCanLeaveOutTheLogLines(t *testing.T) {
	text := notify.NewMessage(sample()).WithoutLines().Text()
	if strings.Contains(text, "Failed password") {
		t.Fatalf("log lines must be left out:\n%s", text)
	}
	if !strings.Contains(text, "SSH brute force") || !strings.Contains(text, "ravnd alerts show 8d6b77cf241b") {
		t.Fatalf("the rest of the message must stay:\n%s", text)
	}
}

func TestOneEventIsNotCalledEvents(t *testing.T) {
	alert := sample()
	alert.EventCount = 1
	if text := notify.NewMessage(alert).Text(); !strings.Contains(text, "1 event") || strings.Contains(text, "1 events") {
		t.Fatalf("want '1 event':\n%s", text)
	}
}

func TestTestMessageSaysThatItIsATest(t *testing.T) {
	message := notify.TestMessage(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	if !strings.Contains(strings.ToLower(message.Subject()), "test") || !strings.Contains(strings.ToLower(message.Text()), "test") {
		t.Fatalf("a test message must say so: %q\n%s", message.Subject(), message.Text())
	}
}
