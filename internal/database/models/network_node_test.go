package models_test

import (
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/database/models"
)

func TestAddEventScoresBySeverity(t *testing.T) {
	node := &models.NetworkNode{}
	node.AddEvent(models.EventSeverityCritical)
	node.AddEvent(models.EventSeverityLow)
	node.AddEvent(models.EventSeverityInfo)

	if node.RiskScore != 21 {
		t.Errorf("want risk 21 (critical 20 + low 1 + info 0), got %d", node.RiskScore)
	}
	if node.TotalEvents != 3 || node.CriticalEvents != 1 || node.LowEvents != 1 {
		t.Errorf("event counters wrong: %+v", node)
	}
	if node.LastEventTime == nil {
		t.Error("last event time not recorded")
	}
}

func TestAddEventCapsRiskAt100(t *testing.T) {
	node := &models.NetworkNode{}
	for range 10 {
		node.AddEvent(models.EventSeverityCritical)
	}
	if node.RiskScore != 100 {
		t.Errorf("want risk capped at 100, got %d", node.RiskScore)
	}
}
