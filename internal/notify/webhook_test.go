package notify_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/notify"
)

type received struct {
	contentType string
	title       string
	body        string
}

func endpoint(t *testing.T, status int) (*httptest.Server, *received) {
	t.Helper()
	got := &received{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		got.contentType = r.Header.Get("Content-Type")
		got.title = r.Header.Get("Title")
		got.body = string(body)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func sendTo(t *testing.T, url, format string) error {
	t.Helper()
	channel := webhook(url)
	channel.Webhook.Format = format
	sender, err := notify.SenderFor(channel)
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	return sender.Send(t.Context(), notify.NewMessage(sample()))
}

func TestWebhookSendsTheAlertAsJSON(t *testing.T) {
	srv, got := endpoint(t, http.StatusOK)
	if err := sendTo(t, srv.URL, notify.FormatJSON); err != nil {
		t.Fatalf("send: %v", err)
	}
	var body struct {
		AlertID    string   `json:"alert_id"`
		RuleID     string   `json:"rule_id"`
		Title      string   `json:"title"`
		Severity   string   `json:"severity"`
		Group      string   `json:"group"`
		EventCount int      `json:"event_count"`
		Lines      []string `json:"lines"`
		Text       string   `json:"text"`
	}
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatalf("the body must be JSON, got %q: %v", got.body, err)
	}
	if got.contentType != "application/json" || body.AlertID != "8d6b77cf241b" || body.RuleID != "ssh-brute-force" ||
		body.Severity != "high" || body.EventCount != 6 || len(body.Lines) != 2 || !strings.Contains(body.Text, "SSH brute force") {
		t.Fatalf("content type %q, body %+v", got.contentType, body)
	}
}

func TestWebhookTextFormatSuitsNtfy(t *testing.T) {
	srv, got := endpoint(t, http.StatusOK)
	if err := sendTo(t, srv.URL, notify.FormatText); err != nil {
		t.Fatalf("send: %v", err)
	}
	if !strings.HasPrefix(got.contentType, "text/plain") || !strings.Contains(got.title, "SSH brute force") ||
		!strings.Contains(got.body, "Failed password for root") {
		t.Fatalf("want a plain body and a Title header, got %+v", got)
	}
}

func TestWebhookSlackFormatHasOneTextField(t *testing.T) {
	srv, got := endpoint(t, http.StatusOK)
	if err := sendTo(t, srv.URL, notify.FormatSlack); err != nil {
		t.Fatalf("send: %v", err)
	}
	var body map[string]string
	if err := json.Unmarshal([]byte(got.body), &body); err != nil || len(body) != 1 || !strings.Contains(body["text"], "SSH brute force") {
		t.Fatalf("want {\"text\": ...}, got %q (%v)", got.body, err)
	}
}

func TestWebhookCanHideLogLines(t *testing.T) {
	srv, got := endpoint(t, http.StatusOK)
	channel := webhook(srv.URL)
	channel.Webhook.HideLogLines = true
	sender, err := notify.SenderFor(channel)
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	if err := sender.Send(t.Context(), notify.NewMessage(sample())); err != nil {
		t.Fatalf("send: %v", err)
	}
	if strings.Contains(got.body, "Failed password") || !strings.Contains(got.body, "SSH brute force") {
		t.Fatalf("log lines must stay on the server, got %q", got.body)
	}
}

func TestWebhookReportsARefusal(t *testing.T) {
	srv, _ := endpoint(t, http.StatusForbidden)
	err := sendTo(t, srv.URL, notify.FormatJSON)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a refused request must be an error that names the status, got %v", err)
	}
}

func TestWebhookErrorDoesNotLeakTheAddressPath(t *testing.T) {
	srv, _ := endpoint(t, http.StatusOK)
	url := srv.URL + "/secret-topic-name"
	srv.Close()
	err := sendTo(t, url, notify.FormatJSON)
	if err == nil {
		t.Fatal("an unreachable endpoint must be an error")
	}
	if strings.Contains(err.Error(), "secret-topic-name") {
		t.Fatalf("the error ends up in logs and must not carry the secret path: %v", err)
	}
}
