package models

import (
	"database/sql"
	"time"
)

type Agent struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Hostname  string         `json:"hostname"`
	Platform  string         `json:"platform"`
	Version   string         `json:"version"`
	IPAddress string         `json:"ip_address"`
	Status    sql.NullString `json:"status"`
	LastSeen  time.Time      `json:"last_seen"`
	Config    []byte         `json:"config"`
	Tags      []byte         `json:"tags"`
	Metadata  []byte         `json:"metadata"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

type AgentCollector struct {
	ID              string    `json:"id"`
	AgentID         string    `json:"agent_id"`
	Name            string    `json:"name"`
	Type            string    `json:"type"`
	Enabled         bool      `json:"enabled"`
	Status          string    `json:"status"`
	EventsProcessed int64     `json:"events_processed"`
	LastError       string    `json:"last_error"`
	Config          []byte    `json:"config"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}
