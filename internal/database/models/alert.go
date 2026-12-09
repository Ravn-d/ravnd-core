package models

import (
	"time"

	"github.com/google/uuid"
)

type Alert struct {
	ID            uuid.UUID      `json:"id"`
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	Query         string         `json:"query"`
	Condition     AlertCondition `json:"condition"`
	Actions       []AlertAction  `json:"actions"`
	Status        string         `json:"status"`
	LastTriggered *time.Time     `json:"lastTriggered,omitempty"`
	CreatedBy     uuid.UUID      `json:"createdBy"`
	CreatedAt     time.Time      `json:"createdAt"`
	UpdatedAt     time.Time      `json:"updatedAt"`
}

type AlertCondition struct {
	Type      string                 `json:"type"`
	Threshold float64                `json:"threshold,omitempty"`
	Operator  string                 `json:"operator,omitempty"`
	Duration  time.Duration          `json:"duration,omitempty"`
	Config    map[string]interface{} `json:"config,omitempty"`
}

type AlertAction struct {
	Type    string                 `json:"type"`
	Config  map[string]interface{} `json:"config"`
	Enabled bool                   `json:"enabled"`
}

type AlertHistory struct {
	ID        uuid.UUID              `json:"id"`
	AlertID   uuid.UUID              `json:"alertId"`
	Value     float64                `json:"value"`
	Metadata  map[string]interface{} `json:"metadata"`
	CreatedAt time.Time              `json:"createdAt"`
}
