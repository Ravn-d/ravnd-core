package logparse_test

import (
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

func TestUnrecognizedLineIsKeptVerbatim(t *testing.T) {
	received := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	line := "some appliance wrote this without any known header"
	ev := logparse.Parse(logparse.Input{Line: line, AgentID: "agent-1", ReceivedAt: received})

	if ev.RawLog != line || ev.Message != line {
		t.Fatalf("raw log %q and message %q must both equal the input line", ev.RawLog, ev.Message)
	}
	if !ev.Timestamp.Equal(received) {
		t.Fatalf("timestamp %v, want the receive time %v", ev.Timestamp, received)
	}
	if ev.ClassUID != logparse.ClassUnknown || ev.SeverityID != logparse.SeverityUnknown {
		t.Fatalf("class %d severity %d, want unknown for both", ev.ClassUID, ev.SeverityID)
	}
	if ev.AgentID != "agent-1" || ev.Host != "" {
		t.Fatalf("agent %q host %q, want agent-1 and no host", ev.AgentID, ev.Host)
	}
}

func TestAmbiguousLocalTimeIsMarked(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skipf("time zone data unavailable: %v", err)
	}
	received := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	ev := logparse.Parse(logparse.Input{
		Line:       "Nov  1 01:30:00 web01 sshd[10]: Failed password for root from 203.0.113.7 port 1 ssh2",
		ReceivedAt: received,
		Location:   loc,
	})
	if ev.Parsed["time_ambiguous"] != "true" {
		t.Fatalf("01:30 on the US fall-back night occurs twice; parsed = %v", ev.Parsed)
	}
}

func TestUnambiguousLocalTimeIsNotMarked(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		t.Skipf("time zone data unavailable: %v", err)
	}
	ev := logparse.Parse(logparse.Input{
		Line:       "Dec  7 10:01:02 web01 sshd[10]: Failed password for root from 203.0.113.7 port 1 ssh2",
		ReceivedAt: time.Date(2026, 12, 7, 18, 5, 0, 0, time.UTC),
		Location:   loc,
	})
	if _, marked := ev.Parsed["time_ambiguous"]; marked {
		t.Fatalf("10:01 in December is not ambiguous; parsed = %v", ev.Parsed)
	}
	want := time.Date(2026, 12, 7, 18, 1, 2, 0, time.UTC)
	if !ev.Timestamp.Equal(want) {
		t.Fatalf("timestamp %v, want %v (10:01:02 PST)", ev.Timestamp, want)
	}
}

func TestClockSkewDoesNotChangeTheYear(t *testing.T) {
	ev := logparse.Parse(logparse.Input{
		Line:       "Dec  8 23:10:01 desktop01 sshd[4242]: Failed password for root from 203.0.113.7 port 50001 ssh2",
		ReceivedAt: time.Date(2026, 12, 8, 15, 1, 10, 0, time.UTC),
	})
	want := time.Date(2026, 12, 8, 23, 10, 1, 0, time.UTC)
	if !ev.Timestamp.Equal(want) {
		t.Fatalf("timestamp %v, want %v: a line 8 hours ahead is clock skew, not last year", ev.Timestamp, want)
	}
}
