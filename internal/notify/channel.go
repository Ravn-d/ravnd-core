package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

type Kind string

const (
	KindWebhook Kind = "webhook"
	KindEmail   Kind = "email"
)

var (
	ErrBadChannel    = errors.New("the channel settings are not valid")
	ErrNoSuchChannel = errors.New("there is no channel with this id")
)

type Channel struct {
	ID          string
	Kind        Kind
	MinSeverity string
	CreatedAt   time.Time
	Webhook     WebhookSettings
	Email       EmailSettings
}

func (c Channel) Target() string {
	switch c.Kind {
	case KindWebhook:
		return hostOf(c.Webhook.URL)
	case KindEmail:
		return c.Email.target()
	}
	return string(c.Kind)
}

func (c Channel) validate() error {
	if _, err := detect.SeverityRank(c.MinSeverity); err != nil {
		return fmt.Errorf("%w: minimum severity %q must be info, low, medium, high or critical", ErrBadChannel, c.MinSeverity)
	}
	switch c.Kind {
	case KindWebhook:
		return c.Webhook.validate()
	case KindEmail:
		return c.Email.validate()
	}
	return fmt.Errorf("%w: unknown kind %q", ErrBadChannel, c.Kind)
}

func (c Channel) kindSettings() (any, error) {
	switch c.Kind {
	case KindWebhook:
		return c.Webhook, nil
	case KindEmail:
		return c.Email, nil
	}
	return nil, fmt.Errorf("%w: unknown kind %q", ErrBadChannel, c.Kind)
}

func (c Channel) encodeSettings() (string, error) {
	settings, err := c.kindSettings()
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return "", fmt.Errorf("encode channel settings: %w", err)
	}
	return string(data), nil
}

func (c *Channel) decodeSettings(raw string) error {
	var target any
	switch c.Kind {
	case KindWebhook:
		target = &c.Webhook
	case KindEmail:
		target = &c.Email
	default:
		return fmt.Errorf("channel %s has the unknown kind %q", c.ID, c.Kind)
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return fmt.Errorf("read the settings of channel %s: %w", c.ID, err)
	}
	return nil
}
