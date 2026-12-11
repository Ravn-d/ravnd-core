package mcp

import (
	"context"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const (
	defaultAlertLimit = 20
	maxAlertLimit     = 200
	maxEvidenceLines  = 10
)

func (t *Tools) getAlerts(ctx context.Context, args map[string]interface{}) ToolsCallResult {
	status := detect.StatusOpen
	if given, ok := args["status"].(string); ok && given != "" {
		status = given
	}
	switch status {
	case detect.StatusOpen, detect.StatusAcknowledged, detect.StatusAll:
	default:
		return ErrorResult("status must be open, acknowledged or all")
	}
	limit := defaultAlertLimit
	if given, ok := args["limit"].(float64); ok && given >= 1 {
		limit = min(int(given), maxAlertLimit)
	}

	store := detect.NewAlertStore(t.db)
	alerts, err := store.List(ctx, status, limit)
	if err != nil {
		return ErrorResult(err.Error())
	}
	out := make([]detect.AlertWithEvents, 0, len(alerts))
	for _, alert := range alerts {
		withEvents, err := store.Evidence(ctx, alert, maxEvidenceLines)
		if err != nil {
			return ErrorResult(err.Error())
		}
		out = append(out, withEvents)
	}
	return jsonResult(map[string]interface{}{"count": len(out), "alerts": out})
}
