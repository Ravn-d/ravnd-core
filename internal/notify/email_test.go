package notify_test

import (
	"encoding/base64"
	"errors"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/internal/smtptest"
)

func mailServer(t *testing.T, options smtptest.Options) *smtptest.Server {
	t.Helper()
	server, err := smtptest.Start(options)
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

func email(server *smtptest.Server) notify.Channel {
	return notify.Channel{Kind: notify.KindEmail, MinSeverity: "medium", Email: notify.EmailSettings{
		Host: server.Host(), Port: server.Port(), Security: notify.SecurityNone,
		From: "ravnd@server.example.lan", To: []string{"admin@example.lan"},
	}}
}

func sendMail(t *testing.T, channel notify.Channel, message notify.Message) error {
	t.Helper()
	sender, err := notify.SenderFor(channel)
	if err != nil {
		t.Fatalf("sender: %v", err)
	}
	return sender.Send(t.Context(), message)
}

func parse(t *testing.T, data string) (mail.Header, string) {
	t.Helper()
	parsed, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatalf("the mail must be well formed: %v\n%s", err, data)
	}
	if got := parsed.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
		t.Fatalf("want a quoted-printable body, got %q", got)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	if err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return parsed.Header, string(body)
}

func TestEmailCarriesTheAlert(t *testing.T) {
	server := mailServer(t, smtptest.Options{})
	if err := sendMail(t, email(server), notify.NewMessage(sample())); err != nil {
		t.Fatalf("send: %v", err)
	}
	mails := server.Mails()
	if len(mails) != 1 || mails[0].From != "ravnd@server.example.lan" || len(mails[0].To) != 1 || mails[0].To[0] != "admin@example.lan" {
		t.Fatalf("want one mail from ravnd to the admin, got %+v", mails)
	}
	header, body := parse(t, mails[0].Data)
	if header.Get("Subject") != "[ravnd] high: SSH brute force" || header.Get("To") != "admin@example.lan" ||
		header.Get("From") != "ravnd@server.example.lan" || header.Get("Date") == "" || header.Get("Message-Id") == "" {
		t.Fatalf("headers %+v", header)
	}
	for _, want := range []string{"SSH brute force", "source_ip=203.0.113.7 host=web01", "Failed password for root from 203.0.113.7 port 4242 ssh2"} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func TestEmailGoesToEveryAddress(t *testing.T) {
	server := mailServer(t, smtptest.Options{})
	channel := email(server)
	channel.Email.To = []string{"admin@example.lan", "oncall@example.lan"}
	if err := sendMail(t, channel, notify.NewMessage(sample())); err != nil {
		t.Fatalf("send: %v", err)
	}
	mails := server.Mails()
	if len(mails) != 1 || len(mails[0].To) != 2 {
		t.Fatalf("want one mail with two recipients, got %+v", mails)
	}
}

func TestEmailLogsInWhenAUserIsSet(t *testing.T) {
	server := mailServer(t, smtptest.Options{OfferAuth: true})
	channel := email(server)
	channel.Email.Username, channel.Email.Password = "ravnd", "s3cret-pass"
	if err := sendMail(t, channel, notify.NewMessage(sample())); err != nil {
		t.Fatalf("send: %v", err)
	}
	mails := server.Mails()
	if len(mails) != 1 {
		t.Fatalf("want one mail, got %+v", mails)
	}
	creds, err := base64.StdEncoding.DecodeString(mails[0].Auth)
	if err != nil || string(creds) != "\x00ravnd\x00s3cret-pass" {
		t.Fatalf("the server must get the user and password, got %q (%v)", creds, err)
	}
}

func TestEmailCanHideLogLines(t *testing.T) {
	server := mailServer(t, smtptest.Options{})
	channel := email(server)
	channel.Email.HideLogLines = true
	if err := sendMail(t, channel, notify.NewMessage(sample())); err != nil {
		t.Fatalf("send: %v", err)
	}
	_, body := parse(t, server.Mails()[0].Data)
	if strings.Contains(body, "Failed password") || !strings.Contains(body, "SSH brute force") {
		t.Fatalf("log lines must stay on the server:\n%s", body)
	}
}

func TestEmailSubjectCannotAddHeaders(t *testing.T) {
	server := mailServer(t, smtptest.Options{})
	alert := sample()
	alert.Title = "brute force\r\nBcc: thief@example.lan"
	if err := sendMail(t, email(server), notify.NewMessage(alert)); err != nil {
		t.Fatalf("send: %v", err)
	}
	mails := server.Mails()
	header, _ := parse(t, mails[0].Data)
	if header.Get("Bcc") != "" || len(mails[0].To) != 1 {
		t.Fatalf("a title with a line break must not become a header, got %+v", header)
	}
}

func TestEmailReportsARefusedRecipient(t *testing.T) {
	server := mailServer(t, smtptest.Options{RefuseRecipient: true})
	err := sendMail(t, email(server), notify.NewMessage(sample()))
	if err == nil || !strings.Contains(err.Error(), "550") {
		t.Fatalf("a refused recipient must be an error with the server's answer, got %v", err)
	}
}

func TestEmailWithStartTLSNeedsAServerThatOffersIt(t *testing.T) {
	server := mailServer(t, smtptest.Options{})
	channel := email(server)
	channel.Email.Security = notify.SecurityStartTLS
	err := sendMail(t, channel, notify.NewMessage(sample()))
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("a server without STARTTLS must be refused, got %v", err)
	}
	if len(server.Mails()) != 0 {
		t.Fatal("nothing may be sent without the encryption that was asked for")
	}
}

func TestEmailErrorDoesNotCarryThePassword(t *testing.T) {
	server := mailServer(t, smtptest.Options{RefuseRecipient: true, OfferAuth: true})
	channel := email(server)
	channel.Email.Username, channel.Email.Password = "ravnd", "s3cret-pass"
	err := sendMail(t, channel, notify.NewMessage(sample()))
	if err == nil || strings.Contains(err.Error(), "s3cret-pass") {
		t.Fatalf("want an error without the password, got %v", err)
	}
}

func TestEmailSettingsAreChecked(t *testing.T) {
	store := notify.NewStore(newDB(t))
	server := mailServer(t, smtptest.Options{})
	for name, change := range map[string]func(*notify.EmailSettings){
		"no mail server":          func(e *notify.EmailSettings) { e.Host = "" },
		"bad port":                func(e *notify.EmailSettings) { e.Port = 70000 },
		"unknown security":        func(e *notify.EmailSettings) { e.Security = "ssl3" },
		"no encryption far away":  func(e *notify.EmailSettings) { e.Host = "smtp.example.com" },
		"no recipient":            func(e *notify.EmailSettings) { e.To = nil },
		"bad recipient":           func(e *notify.EmailSettings) { e.To = []string{"not an address"} },
		"bad sender":              func(e *notify.EmailSettings) { e.From = "ravnd" },
		"password without a user": func(e *notify.EmailSettings) { e.Password = "x" },
	} {
		channel := email(server)
		change(&channel.Email)
		if _, err := store.Add(t.Context(), channel); !errors.Is(err, notify.ErrBadChannel) {
			t.Errorf("%s: want ErrBadChannel, got %v", name, err)
		}
	}
}

func TestEmailChannelIsStoredAndNamedWithoutItsPassword(t *testing.T) {
	store := notify.NewStore(newDB(t))
	server := mailServer(t, smtptest.Options{})
	channel := email(server)
	channel.Email.Username, channel.Email.Password = "ravnd", "s3cret-pass"
	added := addChannel(t, store, channel)

	got, err := store.Channel(t.Context(), added.ID)
	if err != nil || got.Kind != notify.KindEmail || got.Email.Password != "s3cret-pass" || got.Email.To[0] != "admin@example.lan" {
		t.Fatalf("the stored channel must come back complete, got %+v, %v", got, err)
	}
	target := got.Target()
	if !strings.Contains(target, "admin@example.lan") || !strings.Contains(target, server.Host()) || strings.Contains(target, "s3cret-pass") {
		t.Fatalf("the display name must show who gets the mail and through which server, got %q", target)
	}
}
