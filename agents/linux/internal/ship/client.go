package ship

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/source"
	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const ingestPath = "/api/v1/logs/ingest"

var ErrRejected = errors.New("server rejected the batch")

type Client struct {
	endpoint string
	token    string
	agentID  string
	timezone string
	http     *http.Client
}

type wireLog struct {
	Timestamp time.Time         `json:"timestamp"`
	Message   string            `json:"message"`
	Labels    map[string]string `json:"labels"`
}

type wireBatch struct {
	AgentID   string    `json:"agent_id"`
	Timezone  string    `json:"timezone"`
	Timestamp time.Time `json:"timestamp"`
	Count     int       `json:"count"`
	Logs      []wireLog `json:"logs"`
}

func NewClient(serverURL, token, agentID, timezone string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		endpoint: strings.TrimRight(serverURL, "/") + ingestPath,
		token:    token,
		agentID:  agentID,
		timezone: timezone,
		http:     httpClient,
	}
}

func (c *Client) encode(records []source.Record) ([]byte, error) {
	batch := wireBatch{AgentID: c.agentID, Timezone: c.timezone, Timestamp: time.Now().UTC(), Count: len(records)}
	for _, r := range records {
		batch.Logs = append(batch.Logs, wireLog{
			Timestamp: r.ReadAt.UTC(),
			Message:   r.Message,
			Labels:    recordLabels(r),
		})
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return nil, fmt.Errorf("encode batch: %w", err)
	}
	return body, nil
}

func recordLabels(r source.Record) map[string]string {
	labels := map[string]string{"collector": r.Collector, "path": r.Path}
	if r.Position != "" {
		labels["position"] = r.Position
	}
	return labels
}

func (c *Client) Send(ctx context.Context, records []source.Record) (err error) {
	body, err := c.encode(records)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("post batch: %w", err)
	}
	defer closer.Join(&err, resp.Body, "response body")
	if resp.StatusCode == http.StatusAccepted {
		return nil
	}
	detail, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
	return errors.Join(fmt.Errorf("%w: status %d: %s", ErrRejected, resp.StatusCode, strings.TrimSpace(string(detail))), readErr)
}

func LocalTimezone() string {
	if tz := strings.TrimPrefix(os.Getenv("TZ"), ":"); tz != "" && !strings.HasPrefix(tz, "/") {
		return tz
	}
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		if tz := strings.TrimSpace(string(data)); tz != "" {
			return tz
		}
	}
	if target, err := filepath.EvalSymlinks("/etc/localtime"); err == nil {
		if _, tz, ok := strings.Cut(target, "zoneinfo/"); ok {
			return tz
		}
	}
	return "UTC"
}
