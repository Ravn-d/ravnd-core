package device_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/pkg/auth/device"
)

func newFlow(srv *httptest.Server) *device.Flow {
	return device.NewFlow(device.Config{
		AuthorizationEndpoint: srv.URL + "/device/code",
		TokenEndpoint:         srv.URL + "/oauth/token",
		ClientID:              "ravnd-cli",
		Scopes:                []string{"profile:read"},
		PollInterval:          10 * time.Millisecond,
	})
}

func reply(t *testing.T, w http.ResponseWriter, status int, body string) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if _, err := w.Write([]byte(body)); err != nil {
		t.Errorf("write reply: %v", err)
	}
}

func TestRequestDeviceCodeParsesResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != "ravnd-cli" || r.Form.Get("scope") != "profile:read" {
			reply(t, w, http.StatusBadRequest, `{"error":"invalid_request"}`)
			return
		}
		reply(t, w, http.StatusOK, `{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://auth.example/activate","expires_in":900,"interval":5}`)
	}))
	defer srv.Close()

	code, err := newFlow(srv).RequestDeviceCode(context.Background())
	if err != nil {
		t.Fatalf("request device code: %v", err)
	}
	if code.DeviceCode != "dc1" || code.UserCode != "ABCD-EFGH" || code.ExpiresIn != 900 || code.Interval != 5 {
		t.Fatalf("unexpected device code response: %+v", code)
	}
}

func TestRequestDeviceCodeReportsServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(t, w, http.StatusUnauthorized, `{"error":"invalid_client","error_description":"unknown client"}`)
	}))
	defer srv.Close()

	_, err := newFlow(srv).RequestDeviceCode(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_client") || !strings.Contains(err.Error(), "unknown client") {
		t.Fatalf("want error naming invalid_client and its description, got %v", err)
	}
}

func TestPollForTokenWaitsWhilePending(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("device_code") != "dc1" {
			reply(t, w, http.StatusBadRequest, `{"error":"invalid_grant"}`)
			return
		}
		if calls.Add(1) < 3 {
			reply(t, w, http.StatusBadRequest, `{"error":"authorization_pending"}`)
			return
		}
		reply(t, w, http.StatusOK, `{"access_token":"at1","token_type":"Bearer","expires_in":3600,"refresh_token":"rt1"}`)
	}))
	defer srv.Close()

	token, err := newFlow(srv).PollForToken(context.Background(), &device.DeviceCodeResponse{DeviceCode: "dc1", ExpiresIn: 60})
	if err != nil {
		t.Fatalf("poll for token: %v", err)
	}
	if token.AccessToken != "at1" || token.RefreshToken != "rt1" || calls.Load() != 3 {
		t.Fatalf("want token at1 after 3 calls, got %+v after %d calls", token, calls.Load())
	}
}

func TestPollForTokenStopsOnDenial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(t, w, http.StatusBadRequest, `{"error":"access_denied","error_description":"user said no"}`)
	}))
	defer srv.Close()

	_, err := newFlow(srv).PollForToken(context.Background(), &device.DeviceCodeResponse{DeviceCode: "dc1", ExpiresIn: 60})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("want access_denied error, got %v", err)
	}
}

func TestPollForTokenStopsWhenCodeExpired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(t, w, http.StatusBadRequest, `{"error":"authorization_pending"}`)
	}))
	defer srv.Close()

	_, err := newFlow(srv).PollForToken(context.Background(), &device.DeviceCodeResponse{DeviceCode: "dc1", ExpiresIn: 0})
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expiry error, got %v", err)
	}
}

func TestPollForTokenHonoursCancel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reply(t, w, http.StatusBadRequest, `{"error":"authorization_pending"}`)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := newFlow(srv).PollForToken(ctx, &device.DeviceCodeResponse{DeviceCode: "dc1", ExpiresIn: 60})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want context deadline error, got %v", err)
	}
}

func TestRefreshTokenSendsGrant(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "rt1" {
			reply(t, w, http.StatusBadRequest, `{"error":"invalid_grant"}`)
			return
		}
		reply(t, w, http.StatusOK, `{"access_token":"at2","token_type":"Bearer","expires_in":3600}`)
	}))
	defer srv.Close()

	token, err := newFlow(srv).RefreshToken(context.Background(), "rt1")
	if err != nil {
		t.Fatalf("refresh token: %v", err)
	}
	if token.AccessToken != "at2" {
		t.Fatalf("want access token at2, got %+v", token)
	}
}

func TestRequestDeviceCodeReportsNonOAuthError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		if _, err := w.Write([]byte("<html>bad gateway</html>")); err != nil {
			t.Errorf("write reply: %v", err)
		}
	}))
	defer srv.Close()

	_, err := newFlow(srv).RequestDeviceCode(context.Background())
	if err == nil || !strings.Contains(err.Error(), "http_502") {
		t.Fatalf("want error naming http_502, got %v", err)
	}
}
