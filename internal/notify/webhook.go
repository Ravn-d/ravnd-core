package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	FormatJSON  = "json"
	FormatText  = "text"
	FormatSlack = "slack"
)

const (
	webhookTimeout = 15 * time.Second
	replyLimit     = 512
)

type WebhookSettings struct {
	URL          string `json:"url"`
	Format       string `json:"format"`
	HideLogLines bool   `json:"hide_log_lines,omitempty"`
}

func (w WebhookSettings) validate() error {
	u, err := url.Parse(w.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("%w: the address must start with https:// or http://", ErrBadChannel)
	}
	switch w.Format {
	case FormatJSON, FormatText, FormatSlack:
		return nil
	case FormatAlertmanager:
		return validAlertmanagerURL(w.URL)
	}
	return fmt.Errorf("%w: format %q must be %s, %s, %s or %s", ErrBadChannel, w.Format, FormatJSON, FormatText, FormatSlack, FormatAlertmanager)
}

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return "an address that cannot be read"
	}
	return u.Scheme + "://" + u.Host
}

type webhookSender struct {
	settings WebhookSettings
	client   *http.Client
}

func newWebhookSender(settings WebhookSettings) *webhookSender {
	return &webhookSender{settings: settings, client: &http.Client{Timeout: webhookTimeout}}
}

type webhookBody struct {
	Message
	Text string `json:"text"`
}

func (w *webhookSender) encode(message Message) (body []byte, contentType string, err error) {
	switch w.settings.Format {
	case FormatText:
		return []byte(message.Text()), "text/plain; charset=utf-8", nil
	case FormatSlack:
		body, err = json.Marshal(map[string]string{"text": message.Subject() + "\n" + message.Text()})
	case FormatAlertmanager:
		body, err = alertmanagerBody(message)
	default:
		body, err = json.Marshal(webhookBody{Message: message, Text: message.Text()})
	}
	if err != nil {
		return nil, "", fmt.Errorf("encode message: %w", err)
	}
	return body, "application/json", nil
}

func (w *webhookSender) Send(ctx context.Context, message Message) (err error) {
	if w.settings.HideLogLines {
		message = message.WithoutLines()
	}
	body, contentType, err := w.encode(message)
	if err != nil {
		return err
	}
	place := hostOf(w.settings.URL)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.settings.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build the request to %s: %w", place, withoutAddress(err))
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Title", message.Subject())
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("post to %s: %w", place, withoutAddress(err))
	}
	defer closer.Join(&err, resp.Body, "response body")
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	detail, readErr := io.ReadAll(io.LimitReader(resp.Body, replyLimit))
	if readErr != nil {
		return fmt.Errorf("%s answered with status %d: %w", place, resp.StatusCode, readErr)
	}
	return fmt.Errorf("%s answered with status %d: %s", place, resp.StatusCode, strings.TrimSpace(string(detail)))
}

func withoutAddress(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}
