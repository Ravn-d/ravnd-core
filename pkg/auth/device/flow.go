package device

import (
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

type Config struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	ClientID              string
	Scopes                []string
	PollInterval          time.Duration
	ExpiresIn             time.Duration
}

func DefaultConfig() Config {
	return Config{
		AuthorizationEndpoint: "https://auth.ravnd.ai/device/code",
		TokenEndpoint:         "https://auth.ravnd.ai/oauth/token",
		ClientID:              "ravnd-cli",
		Scopes:                []string{"telemetry:write", "profile:read"},
		PollInterval:          5 * time.Second,
		ExpiresIn:             15 * time.Minute,
	}
}

type Flow struct {
	config Config
	client *http.Client
}

func NewFlow(cfg Config) *Flow {
	return &Flow{
		config: cfg,
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

type DeviceCodeResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

type ErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func (f *Flow) RequestDeviceCode(ctx context.Context) (*DeviceCodeResponse, error) {
	data := url.Values{}
	data.Set("client_id", f.config.ClientID)
	data.Set("scope", strings.Join(f.config.Scopes, " "))

	var deviceCode DeviceCodeResponse
	if err := f.postForm(ctx, f.config.AuthorizationEndpoint, data, &deviceCode); err != nil {
		return nil, fmt.Errorf("device code request failed: %w", err)
	}
	return &deviceCode, nil
}

func (f *Flow) PollForToken(ctx context.Context, deviceCode *DeviceCodeResponse) (*TokenResponse, error) {
	interval := time.Duration(deviceCode.Interval) * time.Second
	if interval < time.Second {
		interval = f.config.PollInterval
	}

	expiresAt := time.Now().Add(time.Duration(deviceCode.ExpiresIn) * time.Second)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for device authorization: %w", ctx.Err())
		case <-ticker.C:
		}

		if time.Now().After(expiresAt) {
			return nil, errors.New("device code expired")
		}

		token, err := f.requestToken(ctx, deviceCode.DeviceCode)
		switch {
		case err == nil:
			return token, nil
		case hasAuthCode(err, "authorization_pending"):
		case hasAuthCode(err, "slow_down"):
			interval += 5 * time.Second
			ticker.Reset(interval)
		default:
			return nil, err
		}
	}
}

func (f *Flow) requestToken(ctx context.Context, deviceCode string) (*TokenResponse, error) {
	data := url.Values{}
	data.Set("grant_type", "urn:ietf:params:oauth:grant-type:device_code")
	data.Set("device_code", deviceCode)
	data.Set("client_id", f.config.ClientID)

	var token TokenResponse
	if err := f.postForm(ctx, f.config.TokenEndpoint, data, &token); err != nil {
		return nil, err
	}
	return &token, nil
}

func (f *Flow) RefreshToken(ctx context.Context, refreshToken string) (*TokenResponse, error) {
	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("refresh_token", refreshToken)
	data.Set("client_id", f.config.ClientID)

	var token TokenResponse
	if err := f.postForm(ctx, f.config.TokenEndpoint, data, &token); err != nil {
		return nil, fmt.Errorf("token refresh failed: %w", err)
	}
	return &token, nil
}

func (f *Flow) postForm(ctx context.Context, endpoint string, data url.Values, out any) (err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer closer.Join(&err, resp.Body, "response body")

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return decodeAuthError(resp.StatusCode, body)
	}

	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}
	return nil
}

func decodeAuthError(status int, body []byte) *authError {
	var errResp ErrorResponse
	if err := json.Unmarshal(body, &errResp); err != nil || errResp.Error == "" {
		return &authError{code: fmt.Sprintf("http_%d", status), description: "server returned a non-OAuth error response"}
	}
	return &authError{code: errResp.Error, description: errResp.ErrorDescription}
}

type authError struct {
	code        string
	description string
}

func (e *authError) Error() string {
	return fmt.Sprintf("%s: %s", e.code, e.description)
}

func hasAuthCode(err error, code string) bool {
	var ae *authError
	return errors.As(err, &ae) && ae.code == code
}
