package main

import (
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/ingest"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/internal/smtptest"
	"github.com/Ravn-d/ravnd-core/rules"
)

type hook struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []string
}

func newHook(t *testing.T) *hook {
	t.Helper()
	h := &hook{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.bodies = append(h.bodies, string(body))
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *hook) received() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string{}, h.bodies...)
}

func notifySetup(t *testing.T) {
	t.Helper()
	previous := dbPath
	dbPath = filepath.Join(t.TempDir(), "ravnd.db")
	t.Cleanup(func() {
		dbPath = previous
		outputFormat = "json"
		notifyURL, notifyFormat, notifyMinSeverity, notifyNoLogLines = "", "json", "medium", false
		notifyTo, notifyFrom, notifySMTPHost, notifySMTPPort = nil, "", "", 587
		notifySMTPSecurity, notifySMTPUser, notifySMTPPasswordFile = "starttls", "", ""
		rootCmd.SetIn(nil)
		rootCmd.SetArgs(nil)
	})
}

func runNotify(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetIn(strings.NewReader(stdin))
	rootCmd.SetArgs(append([]string{"notify"}, args...))
	err := rootCmd.Execute()
	return out.String(), err
}

var channelID = regexp.MustCompile(`\b[0-9a-f]{8}\b`)

func TestNotifyAddListTestRemove(t *testing.T) {
	notifySetup(t)
	h := newHook(t)
	secret := h.URL + "/secret-topic-name"

	added, err := runNotify(t, "", "add", "webhook", "--url", secret, "--format", "text")
	if err != nil {
		t.Fatalf("add: %v\n%s", err, added)
	}
	id := channelID.FindString(added)
	if id == "" || strings.Contains(added, "secret-topic-name") {
		t.Fatalf("add must print the new id and must not repeat the secret path:\n%s", added)
	}

	list, err := runNotify(t, "", "list", "-o", "table")
	if err != nil || !strings.Contains(list, id) || !strings.Contains(list, "webhook") || !strings.Contains(list, "medium") ||
		strings.Contains(list, "secret-topic-name") {
		t.Fatalf("list must show the channel without the secret path, got %v:\n%s", err, list)
	}

	tested, err := runNotify(t, "", "test", id)
	if err != nil {
		t.Fatalf("test: %v\n%s", err, tested)
	}
	if got := h.received(); len(got) != 1 || !strings.Contains(strings.ToLower(got[0]), "test") {
		t.Fatalf("the endpoint must get one test message, got %q", got)
	}

	if out, err := runNotify(t, "", "remove", id); err != nil {
		t.Fatalf("remove: %v\n%s", err, out)
	}
	empty, err := runNotify(t, "", "list", "-o", "table")
	if err != nil || !strings.Contains(empty, "ravnd notify add") {
		t.Fatalf("an empty list must say how to add a channel, got %v:\n%s", err, empty)
	}
	if _, err := runNotify(t, "", "remove", id); err == nil {
		t.Fatal("removing a channel twice must fail")
	}
}

func TestNotifyAddAsksForTheAddressWhenItIsNotGiven(t *testing.T) {
	notifySetup(t)
	h := newHook(t)
	out, err := runNotify(t, h.URL+"/typed-topic\n", "add", "webhook")
	if err != nil {
		t.Fatalf("add with a typed address: %v\n%s", err, out)
	}
	if !strings.Contains(out, "Address") || strings.Contains(out, "typed-topic") {
		t.Fatalf("the command must ask for the address and not repeat it:\n%s", out)
	}
	if _, err := runNotify(t, "", "add", "webhook"); err == nil {
		t.Fatal("no address at all must be an error")
	}
}

func TestNotifyAddRefusesBadSettings(t *testing.T) {
	notifySetup(t)
	for name, args := range map[string][]string{
		"bad format":   {"add", "webhook", "--url", "https://ntfy.example.lan/t", "--format", "xml"},
		"bad severity": {"add", "webhook", "--url", "https://ntfy.example.lan/t", "--format", "json", "--min-severity", "urgent"},
		"bad address":  {"add", "webhook", "--url", "ntfy.example.lan/t", "--format", "json", "--min-severity", "medium"},
	} {
		if out, err := runNotify(t, "", args...); err == nil {
			t.Errorf("%s must be refused:\n%s", name, out)
		}
	}
	if _, err := runNotify(t, "", "test", "nosuchid"); err == nil {
		t.Fatal("testing an unknown channel must fail")
	}
}

func TestNotifyTestReportsAFailedSend(t *testing.T) {
	notifySetup(t)
	h := newHook(t)
	added, err := runNotify(t, "", "add", "webhook", "--url", h.URL+"/t", "--format", "json", "--min-severity", "medium")
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	h.Close()
	if out, err := runNotify(t, "", "test", channelID.FindString(added)); err == nil {
		t.Fatalf("a test that cannot be delivered must fail:\n%s", out)
	}
}

func TestRunningServerDeliversANewAlert(t *testing.T) {
	notifySetup(t)
	h := newHook(t)
	if out, err := runNotify(t, "", "add", "webhook", "--url", h.URL+"/t", "--format", "json", "--min-severity", "medium"); err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	provider, err := openProvider(t.Context(), false)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if err := provider.Close(); err != nil {
			t.Errorf("close database: %v", err)
		}
	})
	builtin, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	app := NewApp(provider, AppConfig{Logger: log.New(io.Discard, "", 0), Rules: builtin, NotifyEvery: 20 * time.Millisecond})
	if err := app.Start(t.Context()); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if err := app.Stop(t.Context()); err != nil {
			t.Errorf("stop: %v", err)
		}
	})

	refused := "Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"
	record := ingest.Record{Event: logparse.Parse(logparse.Input{
		Line: refused, Collector: "syslog", AgentID: "web01", ReceivedAt: time.Now().UTC(), Location: time.UTC,
	})}
	store := ingest.NewSQLiteStore(provider.GetDB()).WithDetector(detect.NewDetector(builtin))
	if _, err := store.InsertBatch(t.Context(), []ingest.Record{record}); err != nil {
		t.Fatalf("ingest: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for len(h.received()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	got := h.received()
	if len(got) != 1 || !strings.Contains(got[0], "sudo-not-in-sudoers") || !strings.Contains(got[0], "NOT in sudoers") {
		t.Fatalf("the running server must send the alert once, got %q", got)
	}
}

func startMailServer(t *testing.T) *smtptest.Server {
	t.Helper()
	server, err := smtptest.Start(smtptest.Options{OfferAuth: true})
	if err != nil {
		t.Fatalf("start mail server: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close mail server: %v", err)
		}
	})
	return server
}

func emailArgs(server *smtptest.Server, extra ...string) []string {
	return append([]string{
		"add", "email", "--to", "admin@example.lan", "--from", "ravnd@server.example.lan",
		"--smtp-host", server.Host(), "--smtp-port", strconv.Itoa(server.Port()), "--smtp-security", "none",
	}, extra...)
}

func TestNotifyAddEmailWithAPasswordFile(t *testing.T) {
	notifySetup(t)
	server := startMailServer(t)
	passwordFile := filepath.Join(t.TempDir(), "smtp-password")
	if err := os.WriteFile(passwordFile, []byte("s3cret-pass\n"), 0o600); err != nil {
		t.Fatalf("write password file: %v", err)
	}

	added, err := runNotify(t, "", emailArgs(server, "--smtp-user", "ravnd", "--smtp-password-file", passwordFile, "--to", "oncall@example.lan")...)
	if err != nil {
		t.Fatalf("add email: %v\n%s", err, added)
	}
	id := channelID.FindString(added)
	if id == "" || strings.Contains(added, "s3cret-pass") {
		t.Fatalf("add must print the id and never the password:\n%s", added)
	}

	for _, format := range []string{"table", "json"} {
		list, err := runNotify(t, "", "list", "-o", format)
		if err != nil || !strings.Contains(list, "admin@example.lan") || !strings.Contains(list, "email") || strings.Contains(list, "s3cret-pass") {
			t.Fatalf("list -o %s must show the recipient and never the password, got %v:\n%s", format, err, list)
		}
	}

	if out, err := runNotify(t, "", "test", id); err != nil {
		t.Fatalf("test: %v\n%s", err, out)
	}
	mails := server.Mails()
	if len(mails) != 1 || len(mails[0].To) != 2 || mails[0].Auth == "" || !strings.Contains(mails[0].Data, "Test message from ravnd") {
		t.Fatalf("the mail server must get one test mail for both recipients, with a login, got %+v", mails)
	}
}

func TestNotifyAddEmailReadsThePasswordFromInput(t *testing.T) {
	notifySetup(t)
	server := startMailServer(t)
	out, err := runNotify(t, "typed-pass\n", emailArgs(server, "--smtp-user", "ravnd")...)
	if err != nil {
		t.Fatalf("add email: %v\n%s", err, out)
	}
	if strings.Contains(out, "typed-pass") {
		t.Fatalf("the password must not be repeated:\n%s", out)
	}
	if _, err := runNotify(t, "", "test", channelID.FindString(out)); err != nil {
		t.Fatalf("test: %v", err)
	}
	creds, err := base64.StdEncoding.DecodeString(server.Mails()[0].Auth)
	if err != nil || !strings.HasSuffix(string(creds), "\x00typed-pass") {
		t.Fatalf("the typed password must be the one that is used, got %q (%v)", creds, err)
	}
}

func TestNotifyAddEmailRefusesBadSettings(t *testing.T) {
	notifySetup(t)
	server := startMailServer(t)
	for name, args := range map[string][]string{
		"no password for the user": emailArgs(server, "--smtp-user", "ravnd"),
		"missing password file":    emailArgs(server, "--smtp-user", "ravnd", "--smtp-password-file", "/nonexistent/ravnd/password"),
		"no encryption far away":   {"add", "email", "--to", "a@example.lan", "--from", "r@example.lan", "--smtp-host", "smtp.example.com", "--smtp-security", "none"},
		"no recipient":             {"add", "email", "--from", "r@example.lan", "--smtp-host", server.Host(), "--smtp-security", "none"},
	} {
		if out, err := runNotify(t, "", args...); err == nil {
			t.Errorf("%s must be refused:\n%s", name, out)
		}
		notifyTo, notifySMTPUser, notifySMTPPasswordFile = nil, "", ""
	}
}
