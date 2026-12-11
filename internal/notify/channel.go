package notify

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

type Kind string

const KindWebhook Kind = "webhook"

const (
	FormatJSON  = "json"
	FormatText  = "text"
	FormatSlack = "slack"
)

var (
	ErrBadChannel    = errors.New("the channel settings are not valid")
	ErrNoSuchChannel = errors.New("there is no channel with this id")
)

type WebhookSettings struct {
	URL          string `json:"url"`
	Format       string `json:"format"`
	HideLogLines bool   `json:"hide_log_lines,omitempty"`
}

type Channel struct {
	ID          string
	Kind        Kind
	MinSeverity string
	CreatedAt   time.Time
	Webhook     WebhookSettings
}

func (c Channel) Target() string {
	if c.Kind != KindWebhook {
		return string(c.Kind)
	}
	return hostOf(c.Webhook.URL)
}

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "an address that cannot be read"
	}
	return u.Scheme + "://" + u.Host
}

func (c Channel) validate() error {
	if _, err := detect.SeverityRank(c.MinSeverity); err != nil {
		return fmt.Errorf("%w: minimum severity %q must be info, low, medium, high or critical", ErrBadChannel, c.MinSeverity)
	}
	if c.Kind != KindWebhook {
		return fmt.Errorf("%w: unknown kind %q", ErrBadChannel, c.Kind)
	}
	return c.Webhook.validate()
}

func (w WebhookSettings) validate() error {
	u, err := url.Parse(w.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%w: the address must start with https:// or http://", ErrBadChannel)
	}
	switch w.Format {
	case FormatJSON, FormatText, FormatSlack:
		return nil
	}
	return fmt.Errorf("%w: format %q must be %s, %s or %s", ErrBadChannel, w.Format, FormatJSON, FormatText, FormatSlack)
}

func (c Channel) encodeSettings() (string, error) {
	data, err := json.Marshal(c.Webhook)
	if err != nil {
		return "", fmt.Errorf("encode channel settings: %w", err)
	}
	return string(data), nil
}

func (c *Channel) decodeSettings(raw string) error {
	if err := json.Unmarshal([]byte(raw), &c.Webhook); err != nil {
		return fmt.Errorf("read the settings of channel %s: %w", c.ID, err)
	}
	return nil
}
