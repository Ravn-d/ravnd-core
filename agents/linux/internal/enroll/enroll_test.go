package enroll_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/agents/linux/internal/agentconfig"
	"github.com/Ravn-d/ravnd-core/agents/linux/internal/enroll"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

const goodCode = "ABCD-EFGH"

type fakeServer struct {
	*httptest.Server
	t           *testing.T
	fingerprint string
	requests    atomic.Int32
	events      atomic.Int32
	enrollCode  int
	omitCount   bool
}

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	cert, fingerprint, err := tlscert.LoadOrCreate(t.TempDir(), []string{"localhost"})
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	f := &fakeServer{t: t, fingerprint: fingerprint}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/agents/enroll", f.enroll)
	mux.HandleFunc("GET /api/v1/status", f.status)
	f.Server = httptest.NewUnstartedServer(mux)
	f.TLS = tlscert.ServerConfig(cert)
	f.StartTLS()
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) write(w http.ResponseWriter, body string) {
	if _, err := io.WriteString(w, body); err != nil {
		f.t.Errorf("write response: %v", err)
	}
}

func (f *fakeServer) enroll(w http.ResponseWriter, r *http.Request) {
	f.requests.Add(1)
	var body struct {
		Code    string `json:"code"`
		AgentID string `json:"agent_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case f.enrollCode != 0:
		w.WriteHeader(f.enrollCode)
		f.write(w, `{"error":"refused by the test"}`)
	case body.Code != goodCode:
		w.WriteHeader(http.StatusUnauthorized)
		f.write(w, `{"error":"the join code is wrong, used or expired"}`)
	default:
		f.write(w, `{"agent_id":"`+body.AgentID+`","token":"rvd_secret_for_`+body.AgentID+`"}`)
	}
}

func (f *fakeServer) status(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer rvd_secret_for_web01" {
		w.WriteHeader(http.StatusUnauthorized)
		f.write(w, `{"error":"unknown or revoked token"}`)
		return
	}
	if f.omitCount {
		f.write(w, `{"status":"running","log_count":7}`)
		return
	}
	f.write(w, fmt.Sprintf(`{"status":"running","agent_id":"web01","agent_events":%d}`, f.events.Load()))
}

func (f *fakeServer) request() enroll.Request {
	return enroll.Request{ServerURL: f.URL, JoinCode: goodCode, Fingerprint: f.fingerprint, AgentID: "web01"}
}

func TestExchangeTurnsAJoinCodeIntoAToken(t *testing.T) {
	f := newFakeServer(t)
	token, err := enroll.Exchange(t.Context(), f.request())
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if token != "rvd_secret_for_web01" {
		t.Fatalf("token %q, want the one the server gave", token)
	}
}

func TestExchangeSendsNothingToAnImpostor(t *testing.T) {
	f := newFakeServer(t)
	_, other, err := tlscert.LoadOrCreate(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("other certificate: %v", err)
	}
	req := f.request()
	req.Fingerprint = other

	_, err = enroll.Exchange(t.Context(), req)
	if !errors.Is(err, tlscert.ErrFingerprintMismatch) {
		t.Fatalf("want ErrFingerprintMismatch, got %v", err)
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("the join code reached a server with the wrong fingerprint (%d requests)", n)
	}
	if strings.Contains(err.Error(), goodCode) {
		t.Fatalf("the error must not repeat the join code: %v", err)
	}
}

func TestExchangeExplainsEachRefusal(t *testing.T) {
	cases := []struct {
		name   string
		status int
		code   string
		want   error
	}{
		{"wrong, used or expired code", 0, "ZZZZ-ZZZZ", enroll.ErrCodeRefused},
		{"host name already enrolled", http.StatusConflict, goodCode, enroll.ErrAlreadyEnrolled},
		{"too many wrong codes", http.StatusTooManyRequests, goodCode, enroll.ErrTooManyAttempts},
		{"server without enrollment", http.StatusNotFound, goodCode, enroll.ErrServerTooOld},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeServer(t)
			f.enrollCode = c.status
			req := f.request()
			req.JoinCode = c.code
			if _, err := enroll.Exchange(t.Context(), req); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestExchangeSaysWhenTheServerCannotBeReached(t *testing.T) {
	f := newFakeServer(t)
	req := f.request()
	f.Close()
	_, err := enroll.Exchange(t.Context(), req)
	if !errors.Is(err, enroll.ErrUnreachable) || !strings.Contains(err.Error(), req.ServerURL) {
		t.Fatalf("want ErrUnreachable that names the address, got %v", err)
	}
}

func TestExchangeChecksItsInputFirst(t *testing.T) {
	f := newFakeServer(t)
	for name, change := range map[string]func(*enroll.Request){
		"no TLS":          func(r *enroll.Request) { r.ServerURL = "http://logs.example.lan:8080" },
		"no address":      func(r *enroll.Request) { r.ServerURL = "" },
		"no join code":    func(r *enroll.Request) { r.JoinCode = "" },
		"no host name":    func(r *enroll.Request) { r.AgentID = "" },
		"bad fingerprint": func(r *enroll.Request) { r.Fingerprint = "sha256:1234" },
		"no fingerprint":  func(r *enroll.Request) { r.Fingerprint = "" },
	} {
		req := f.request()
		change(&req)
		if _, err := enroll.Exchange(t.Context(), req); !errors.Is(err, enroll.ErrBadRequest) {
			t.Errorf("%s: want ErrBadRequest, got %v", name, err)
		}
	}
	if n := f.requests.Load(); n != 0 {
		t.Fatalf("bad input must not reach the server (%d requests)", n)
	}
}

func TestWriteConfigMakesAConfigTheAgentCanLoad(t *testing.T) {
	f := newFakeServer(t)
	path := filepath.Join(t.TempDir(), "etc", "agent.json")
	if err := enroll.WriteConfig(path, f.request(), "rvd_secret_for_web01", enroll.Owner{}); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := agentconfig.Load(path)
	if err != nil {
		t.Fatalf("the agent must be able to load the written config: %v", err)
	}
	if cfg.ServerURL != f.URL || cfg.Token != "rvd_secret_for_web01" || cfg.TLSFingerprint != f.fingerprint || cfg.AgentID != "web01" {
		t.Fatalf("config %+v does not carry the enrollment", cfg)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("without a group the config must be private to its owner, got %o", mode)
	}
}

func TestWriteConfigKeepsOtherSettings(t *testing.T) {
	f := newFakeServer(t)
	path := filepath.Join(t.TempDir(), "agent.json")
	old := `{"server_url":"https://old.example.lan:8080","token":"rvd_old","tls_fingerprint":"` + f.fingerprint + `",
		"batch_size":50,"extra_sources":[{"kind":"file","path":"/var/log/nginx/access.log","collector":"nginx"}]}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := enroll.WriteConfig(path, f.request(), "rvd_new", enroll.Owner{}); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := agentconfig.Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Token != "rvd_new" || cfg.ServerURL != f.URL {
		t.Fatalf("the new enrollment must replace the old one, got %+v", cfg)
	}
	if cfg.BatchSize != 50 || len(cfg.ExtraSources) != 1 || cfg.ExtraSources[0].Path != "/var/log/nginx/access.log" {
		t.Fatalf("settings that enrollment does not own must be kept, got %+v", cfg)
	}
	leftovers, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.tmp*"))
	if err != nil || len(leftovers) != 0 {
		t.Fatalf("no temporary file may stay behind, got %v (%v)", leftovers, err)
	}
}

func TestWriteConfigRefusesToDestroyAConfigItCannotRead(t *testing.T) {
	f := newFakeServer(t)
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte("{ not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := enroll.WriteConfig(path, f.request(), "rvd_new", enroll.Owner{}); err == nil {
		t.Fatal("a config that cannot be read must not be overwritten")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "{ not json" {
		t.Fatalf("the old file must be untouched, got %q (%v)", data, err)
	}
}

func TestCheckReportsTheLinesOfThisHost(t *testing.T) {
	f := newFakeServer(t)
	f.events.Store(12)
	status, err := enroll.Check(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if status.AgentID != "web01" || !status.Counted || status.Lines != 12 {
		t.Fatalf("status %+v, want web01 with 12 lines", status)
	}
}

func TestCheckSaysWhenTheTokenIsRefused(t *testing.T) {
	f := newFakeServer(t)
	if _, err := enroll.Check(t.Context(), f.URL, "rvd_revoked", f.fingerprint); !errors.Is(err, enroll.ErrTokenRefused) {
		t.Fatalf("want ErrTokenRefused, got %v", err)
	}
}

func TestCheckWorksWithAServerThatDoesNotCount(t *testing.T) {
	f := newFakeServer(t)
	f.omitCount = true
	status, err := enroll.Check(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint)
	if err != nil || status.Counted {
		t.Fatalf("an older server must give a status without a count, got %+v, %v", status, err)
	}
}

func TestWaitForLinesReturnsWhenTheFirstLineArrives(t *testing.T) {
	f := newFakeServer(t)
	go func() {
		time.Sleep(60 * time.Millisecond)
		f.events.Store(3)
	}()
	status, err := enroll.WaitForLines(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint, enroll.Wait{Limit: 2 * time.Second, Every: 10 * time.Millisecond})
	if err != nil || status.Lines != 3 {
		t.Fatalf("want 3 lines after a short wait, got %+v, %v", status, err)
	}
}

func TestWaitForLinesGivesUp(t *testing.T) {
	f := newFakeServer(t)
	_, err := enroll.WaitForLines(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint, enroll.Wait{Limit: 80 * time.Millisecond, Every: 10 * time.Millisecond})
	if !errors.Is(err, enroll.ErrNoLinesYet) {
		t.Fatalf("want ErrNoLinesYet, got %v", err)
	}
}

func TestWaitForLinesIgnoresLinesFromBefore(t *testing.T) {
	f := newFakeServer(t)
	f.events.Store(4)
	wait := enroll.Wait{Limit: 80 * time.Millisecond, Every: 10 * time.Millisecond, Above: 4}
	if _, err := enroll.WaitForLines(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint, wait); !errors.Is(err, enroll.ErrNoLinesYet) {
		t.Fatalf("4 old lines are not a new line, want ErrNoLinesYet, got %v", err)
	}
	go func() {
		time.Sleep(40 * time.Millisecond)
		f.events.Store(5)
	}()
	wait.Limit = 2 * time.Second
	status, err := enroll.WaitForLines(t.Context(), f.URL, "rvd_secret_for_web01", f.fingerprint, wait)
	if err != nil || status.Lines != 5 {
		t.Fatalf("the fifth line must end the wait, got %+v, %v", status, err)
	}
}
