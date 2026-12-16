package notify

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	FormatAlertmanager = "alertmanager"
	alertmanagerPath   = "/api/v2/alerts"
)

var labelName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

type alertmanagerAlert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"startsAt"`
}

func alertmanagerBody(message Message) ([]byte, error) {
	labels := map[string]string{
		"alertname": message.RuleID,
		"severity":  message.Severity,
		"source":    "ravnd",
		"alert_id":  message.AlertID,
	}
	for _, pair := range strings.Fields(message.Group) {
		name, value, ok := strings.Cut(pair, "=")
		if ok && labelName.MatchString(name) && value != "" {
			if _, taken := labels[name]; !taken {
				labels[name] = value
			}
		}
	}
	alert := alertmanagerAlert{
		Labels:      labels,
		Annotations: map[string]string{"summary": message.Title, "description": message.Text()},
		StartsAt:    message.FirstSeen,
	}
	body, err := json.Marshal([]alertmanagerAlert{alert})
	if err != nil {
		return nil, fmt.Errorf("encode the alert for Alertmanager: %w", err)
	}
	return body, nil
}

func validAlertmanagerURL(address string) error {
	u, err := url.Parse(address)
	if err != nil || !strings.HasSuffix(strings.TrimRight(u.Path, "/"), alertmanagerPath) {
		return fmt.Errorf("%w: the Alertmanager address must end with %s, for example http://alertmanager:9093%s", ErrBadChannel, alertmanagerPath, alertmanagerPath)
	}
	return nil
}
