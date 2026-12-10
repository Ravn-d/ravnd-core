package enroll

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
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const (
	enrollPath   = "/api/v1/agents/enroll"
	statusPath   = "/api/v1/status"
	replyLimit   = 4 << 10
	requestLimit = 30 * time.Second
)

var (
	ErrBadRequest      = errors.New("enrollment needs -server https://..., -join and -fingerprint")
	ErrCodeRefused     = errors.New("the server refused the join code: it is wrong, already used or expired. Make a new one on the server with: sudo ravnd agent enroll")
	ErrAlreadyEnrolled = errors.New("a host with this name is already enrolled. To set it up again, make the code on the server with: sudo ravnd agent enroll --replace")
	ErrTooManyAttempts = errors.New("the server saw too many wrong join codes. Wait one minute and try again")
	ErrServerTooOld    = errors.New("the server does not know enrollment. Update ravnd on the server")
	ErrUnreachable     = errors.New("could not reach the server")
	ErrTokenRefused    = errors.New("the server refused the token of this host. Enroll the host again")
	ErrNoLinesYet      = errors.New("the server has no line from this host yet")
)

type Request struct {
	ServerURL   string
	JoinCode    string
	Fingerprint string
	AgentID     string
}

func (r Request) validate() error {
	u, err := url.Parse(r.ServerURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%w: the server address %q must start with https://", ErrBadRequest, r.ServerURL)
	}
	if strings.TrimSpace(r.JoinCode) == "" {
		return fmt.Errorf("%w: the join code is empty", ErrBadRequest)
	}
	if r.AgentID == "" {
		return fmt.Errorf("%w: the host name is unknown, give one with -agent-id", ErrBadRequest)
	}
	if _, err := tlscert.NormalizeFingerprint(r.Fingerprint); err != nil {
		return fmt.Errorf("%w: fingerprint: %w", ErrBadRequest, err)
	}
	return nil
}

func pinnedClient(fingerprint string) (*http.Client, error) {
	tlsConfig, err := tlscert.PinnedClientConfig(fingerprint)
	if err != nil {
		return nil, fmt.Errorf("fingerprint: %w", err)
	}
	return &http.Client{Timeout: requestLimit, Transport: &http.Transport{TLSClientConfig: tlsConfig}}, nil
}

func transportError(serverURL string, err error) error {
	if errors.Is(err, tlscert.ErrFingerprintMismatch) {
		return fmt.Errorf("the server at %s does not have the fingerprint that was given; nothing was sent to it: %w",
			serverURL, tlscert.ErrFingerprintMismatch)
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return fmt.Errorf("%w at %s: %w", ErrUnreachable, serverURL, err)
}

func Exchange(ctx context.Context, req Request) (token string, err error) {
	if err := req.validate(); err != nil {
		return "", err
	}
	client, err := pinnedClient(req.Fingerprint)
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	body, err := json.Marshal(map[string]string{"code": req.JoinCode, "agent_id": req.AgentID})
	if err != nil {
		return "", fmt.Errorf("encode enrollment: %w", err)
	}
	base := strings.TrimRight(req.ServerURL, "/")
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, base+enrollPath, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("build enrollment request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", transportError(base, err)
	}
	defer closer.Join(&err, resp.Body, "response body")
	if err := refusal(resp); err != nil {
		return "", err
	}
	var reply struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, replyLimit)).Decode(&reply); err != nil || reply.Token == "" {
		return "", fmt.Errorf("the server at %s gave an answer without a token", base)
	}
	return reply.Token, nil
}

func refusal(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return ErrCodeRefused
	case http.StatusConflict:
		return ErrAlreadyEnrolled
	case http.StatusTooManyRequests:
		return ErrTooManyAttempts
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ErrServerTooOld
	}
	detail, err := io.ReadAll(io.LimitReader(resp.Body, 512))
	if err != nil {
		return fmt.Errorf("the server answered with status %d: %w", resp.StatusCode, err)
	}
	return fmt.Errorf("the server answered with status %d: %s", resp.StatusCode, strings.TrimSpace(string(detail)))
}

type Status struct {
	AgentID string
	Lines   int
	Counted bool
}

func Check(ctx context.Context, serverURL, token, fingerprint string) (status Status, err error) {
	client := &http.Client{Timeout: requestLimit}
	if fingerprint != "" {
		if client, err = pinnedClient(fingerprint); err != nil {
			return Status{}, err
		}
	}
	defer client.CloseIdleConnections()
	base := strings.TrimRight(serverURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+statusPath, nil)
	if err != nil {
		return Status{}, fmt.Errorf("build status request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return Status{}, transportError(base, err)
	}
	defer closer.Join(&err, resp.Body, "response body")
	if resp.StatusCode == http.StatusUnauthorized {
		return Status{}, ErrTokenRefused
	}
	if resp.StatusCode != http.StatusOK {
		return Status{}, fmt.Errorf("the server at %s answered the status question with %d", base, resp.StatusCode)
	}
	var reply struct {
		AgentID string `json:"agent_id"`
		Lines   *int   `json:"agent_events"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, replyLimit)).Decode(&reply); err != nil {
		return Status{}, fmt.Errorf("read the status from %s: %w", base, err)
	}
	status = Status{AgentID: reply.AgentID}
	if reply.Lines != nil {
		status.Lines, status.Counted = *reply.Lines, true
	}
	return status, nil
}

type Wait struct {
	Limit time.Duration
	Every time.Duration
	Above int
}

func WaitForLines(ctx context.Context, serverURL, token, fingerprint string, wait Wait) (Status, error) {
	ctx, cancel := context.WithTimeout(ctx, wait.Limit)
	defer cancel()
	ticker := time.NewTicker(wait.Every)
	defer ticker.Stop()
	for {
		status, err := Check(ctx, serverURL, token, fingerprint)
		if err != nil && ctx.Err() == nil {
			return Status{}, err
		}
		if err == nil && (!status.Counted || status.Lines > wait.Above) {
			return status, nil
		}
		select {
		case <-ctx.Done():
			return status, ErrNoLinesYet
		case <-ticker.C:
		}
	}
}
