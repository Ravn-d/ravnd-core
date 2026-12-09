package models

import (
	"time"

	"github.com/google/uuid"
)

type Device struct {
	ID          uuid.UUID              `json:"id"`
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Type        string                 `json:"type"`
	Status      string                 `json:"status"`
	Metadata    map[string]interface{} `json:"metadata"`
	LastSeenAt  time.Time              `json:"lastSeenAt"`
	CreatedAt   time.Time              `json:"createdAt"`
	UpdatedAt   time.Time              `json:"updatedAt"`
}

type DeviceGroup struct {
	ID          uuid.UUID `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type DeviceMetric struct {
	ID          uuid.UUID `json:"id"`
	DeviceID    uuid.UUID `json:"deviceId"`
	MetricName  string    `json:"metricName"`
	MetricValue float64   `json:"metricValue"`
	Timestamp   time.Time `json:"timestamp"`
}
