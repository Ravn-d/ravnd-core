package telemetry_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/pkg/telemetry"
)

func TestFilterAllowsRealPayloads(t *testing.T) {
	f := telemetry.NewFilter()
	aggregate := telemetry.AggregatePayload{UUID: "u1", ActiveFeatures: []string{"ingest"}, QueryCount1h: 3, Timestamp: time.Now()}
	threat := &telemetry.ThreatPayload{UUID: "u1", SignatureIDTriggered: "ssh-brute-force", Severity: "high", Count: 5, Timestamp: time.Now()}

	for name, payload := range map[string]any{"aggregate value": aggregate, "threat pointer": threat} {
		if err := f.Validate(payload); err != nil {
			t.Errorf("%s: want allowed, got %v", name, err)
		}
	}
}

func TestFilterBlocksSensitiveFieldNames(t *testing.T) {
	f := telemetry.NewFilter()
	cases := map[string]any{
		"source ip": struct {
			IP string `json:"source_ip"`
		}{IP: "x"},
		"mixed case": struct {
			U string `json:"Username,omitempty"`
		}{U: "x"},
		"embedded token": struct {
			K string `json:"refresh_token"`
		}{K: "x"},
	}
	for name, payload := range cases {
		if err := f.Validate(payload); err == nil || !strings.Contains(err.Error(), "blocked field") {
			t.Errorf("%s: want blocked field error, got %v", name, err)
		}
	}
}

func TestFilterBlocksSensitiveValues(t *testing.T) {
	f := telemetry.NewFilter()
	cases := map[string]string{
		"ipv4":       "seen from 10.0.0.5",
		"email":      "contact alice@example.com",
		"credential": "token=abc123",
	}
	for name, value := range cases {
		payload := struct {
			Note string `json:"note"`
		}{Note: value}
		if err := f.Validate(payload); err == nil || !strings.Contains(err.Error(), "sensitive data") {
			t.Errorf("%s: want sensitive data error, got %v", name, err)
		}
	}
}

func TestFilterIgnoresNonStructPayloads(t *testing.T) {
	if err := telemetry.NewFilter().Validate("plain string 10.0.0.5"); err != nil {
		t.Fatalf("non-struct payloads are not inspected by Validate, got %v", err)
	}
}

func TestSanitizeStripsAndRedacts(t *testing.T) {
	payload := map[string]any{
		"count":  2,
		"detail": map[string]any{"hostname": "web01", "note": "from 192.168.1.20"},
		"notes":  []any{"ok", "mail bob@example.com"},
	}
	out, err := telemetry.NewFilter().Sanitize(payload)
	if err != nil {
		t.Fatalf("sanitize: %v", err)
	}
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("encode sanitized payload: %v", err)
	}
	text := string(data)
	for _, leaked := range []string{"web01", "hostname", "192.168.1.20", "bob@example.com"} {
		if strings.Contains(text, leaked) {
			t.Errorf("sanitized payload still contains %q: %s", leaked, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") || !strings.Contains(text, `"count":2`) {
		t.Errorf("sanitized payload lost safe data or redaction marker: %s", text)
	}
}

type captured struct {
	body   []byte
	header http.Header
}

func newCollector(t *testing.T, got chan<- captured) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		got <- captured{body: body, header: r.Header.Clone()}
		w.WriteHeader(http.StatusAccepted)
	}))
}

func TestSendThreatPostsSignedEnvelope(t *testing.T) {
	got := make(chan captured, 1)
	srv := newCollector(t, got)
	defer srv.Close()

	cfg := telemetry.DefaultConfig()
	cfg.Enabled = true
	cfg.Endpoint = srv.URL
	cfg.UUID = "instance-1"
	cfg.HMACSecret = []byte("0123456789abcdef0123456789abcdef")
	telemetry.NewService(cfg).SendThreat(context.Background(), "ssh-brute-force", "high", 5)

	select {
	case req := <-got:
		var envelope telemetry.Envelope
		if err := json.Unmarshal(req.body, &envelope); err != nil {
			t.Fatalf("decode envelope: %v", err)
		}
		if envelope.Type != telemetry.PayloadTypeThreat {
			t.Errorf("want threat envelope, got %q", envelope.Type)
		}
		if req.header.Get("X-Ravnd-UUID") != "instance-1" || req.header.Get("X-Ravnd-HMAC") == "" {
			t.Errorf("missing identity or signature headers: %v", req.header)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("collector received nothing")
	}
}

func TestDebugModeLogsInsteadOfSending(t *testing.T) {
	got := make(chan captured, 1)
	srv := newCollector(t, got)
	defer srv.Close()

	var out bytes.Buffer
	cfg := telemetry.DefaultConfig()
	cfg.Enabled = true
	cfg.Debug = true
	cfg.Endpoint = srv.URL
	cfg.DebugLog = log.New(&out, "", 0)
	telemetry.NewService(cfg).SendThreat(context.Background(), "ssh-brute-force", "high", 5)

	select {
	case <-got:
		t.Fatal("debug mode must not contact the endpoint")
	default:
	}
	if !strings.Contains(out.String(), "Would send") || !strings.Contains(out.String(), "ssh-brute-force") {
		t.Fatalf("debug log missing payload: %q", out.String())
	}
}
