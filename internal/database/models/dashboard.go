package models

import (
	"time"

	"github.com/google/uuid"
)

type Dashboard struct {
	ID          uuid.UUID         `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Layout      []DashboardWidget `json:"layout"`
	UserID      uuid.UUID         `json:"userId"`
	IsPublic    bool              `json:"isPublic"`
	CreatedAt   time.Time         `json:"createdAt"`
	UpdatedAt   time.Time         `json:"updatedAt"`
}

type DashboardWidget struct {
	ID       uuid.UUID               `json:"id"`
	Type     string                  `json:"type"`
	Title    string                  `json:"title"`
	Query    string                  `json:"query"`
	Config   map[string]interface{}  `json:"config"`
	Position DashboardWidgetPosition `json:"position"`
}

type DashboardWidgetPosition struct {
	X      int `json:"x"`
	Y      int `json:"y"`
	Width  int `json:"width"`
	Height int `json:"height"`
}

type DashboardShare struct {
	DashboardID uuid.UUID `json:"dashboardId"`
	UserID      uuid.UUID `json:"userId"`
	Permission  string    `json:"permission"`
	CreatedAt   time.Time `json:"createdAt"`
}
