package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/randid"
)

const (
	SecurityStartTLS = "starttls"
	SecurityTLS      = "tls"
	SecurityNone     = "none"

	emailTimeout = 20 * time.Second
)

type EmailSettings struct {
	Host         string   `json:"host"`
	Port         int      `json:"port"`
	Security     string   `json:"security"`
	Username     string   `json:"username,omitempty"`
	Password     string   `json:"password,omitempty"`
	From         string   `json:"from"`
	To           []string `json:"to"`
	HideLogLines bool     `json:"hide_log_lines,omitempty"`
}

func (e EmailSettings) target() string {
	return strings.Join(e.To, ", ") + " through " + e.Host
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (e EmailSettings) validate() error {
	if e.Host == "" || e.Port < 1 || e.Port > 65535 {
		return fmt.Errorf("%w: a mail server name and a port from 1 to 65535 are needed", ErrBadChannel)
	}
	switch e.Security {
	case SecurityStartTLS, SecurityTLS:
	case SecurityNone:
		if !isLoopback(e.Host) {
			return fmt.Errorf("%w: mail without encryption is only allowed to a mail server on this machine", ErrBadChannel)
		}
	default:
		return fmt.Errorf("%w: security %q must be %s, %s or %s", ErrBadChannel, e.Security, SecurityStartTLS, SecurityTLS, SecurityNone)
	}
	if e.Password != "" && e.Username == "" {
		return fmt.Errorf("%w: a password needs a user name", ErrBadChannel)
	}
	return e.validateAddresses()
}

func (e EmailSettings) validateAddresses() error {
	if _, err := mail.ParseAddress(e.From); err != nil {
		return fmt.Errorf("%w: the sender %q is not a mail address", ErrBadChannel, e.From)
	}
	if len(e.To) == 0 {
		return fmt.Errorf("%w: at least one recipient is needed", ErrBadChannel)
	}
	for _, to := range e.To {
		if _, err := mail.ParseAddress(to); err != nil {
			return fmt.Errorf("%w: the recipient %q is not a mail address", ErrBadChannel, to)
		}
	}
	return nil
}

type emailSender struct {
	settings EmailSettings
	now      func() time.Time
}

func newEmailSender(settings EmailSettings) *emailSender {
	return &emailSender{settings: settings, now: time.Now}
}

func bareAddress(address string) (string, error) {
	parsed, err := mail.ParseAddress(address)
	if err != nil {
		return "", fmt.Errorf("mail address %q: %w", address, err)
	}
	return parsed.Address, nil
}

func oneLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool { return r == '\r' || r == '\n' }), " ")
}

func (s *emailSender) compose(message Message) ([]byte, error) {
	from, err := bareAddress(s.settings.From)
	if err != nil {
		return nil, err
	}
	id, err := randid.Hex(12)
	if err != nil {
		return nil, fmt.Errorf("make message id: %w", err)
	}
	_, domain, _ := strings.Cut(from, "@")
	var buf bytes.Buffer
	for _, header := range []string{
		"From: " + oneLine(s.settings.From),
		"To: " + oneLine(strings.Join(s.settings.To, ", ")),
		"Subject: " + mime.QEncoding.Encode("utf-8", oneLine(message.Subject())),
		"Date: " + s.now().Format(time.RFC1123Z),
		"Message-ID: <" + id + "@" + domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: quoted-printable",
	} {
		buf.WriteString(header + "\r\n")
	}
	buf.WriteString("\r\n")
	body := quotedprintable.NewWriter(&buf)
	if _, err := body.Write([]byte(message.Text())); err != nil {
		return nil, fmt.Errorf("encode mail body: %w", err)
	}
	if err := body.Close(); err != nil {
		return nil, fmt.Errorf("encode mail body: %w", err)
	}
	return buf.Bytes(), nil
}

func (s *emailSender) dial(ctx context.Context) (net.Conn, error) {
	address := net.JoinHostPort(s.settings.Host, strconv.Itoa(s.settings.Port))
	dialer := &net.Dialer{Timeout: emailTimeout}
	if s.settings.Security == SecurityTLS {
		conn, err := (&tls.Dialer{NetDialer: dialer, Config: s.tlsConfig()}).DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, fmt.Errorf("connect with TLS: %w", err)
		}
		return conn, nil
	}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	return conn, nil
}

func (s *emailSender) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: s.settings.Host, MinVersion: tls.VersionTLS12}
}

func (s *emailSender) connect(ctx context.Context) (*smtp.Client, error) {
	conn, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = s.now().Add(emailTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, errors.Join(fmt.Errorf("set a time limit: %w", err), conn.Close())
	}
	client, err := smtp.NewClient(conn, s.settings.Host)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("greeting: %w", err), conn.Close())
	}
	if err := s.secure(client); err != nil {
		return nil, errors.Join(err, client.Close())
	}
	return client, nil
}

func (s *emailSender) secure(client *smtp.Client) error {
	if s.settings.Security == SecurityStartTLS {
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return errors.New("the server does not offer STARTTLS, so the mail would not be encrypted")
		}
		if err := client.StartTLS(s.tlsConfig()); err != nil {
			return fmt.Errorf("start TLS: %w", err)
		}
	}
	if s.settings.Username == "" {
		return nil
	}
	if err := client.Auth(smtp.PlainAuth("", s.settings.Username, s.settings.Password, s.settings.Host)); err != nil {
		return fmt.Errorf("log in as %s: %w", s.settings.Username, err)
	}
	return nil
}

func (s *emailSender) transmit(client *smtp.Client, data []byte) error {
	from, err := bareAddress(s.settings.From)
	if err != nil {
		return err
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("sender %s: %w", from, err)
	}
	for _, recipient := range s.settings.To {
		to, err := bareAddress(recipient)
		if err != nil {
			return err
		}
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("recipient %s: %w", to, err)
		}
	}
	body, err := client.Data()
	if err != nil {
		return fmt.Errorf("start the mail: %w", err)
	}
	if _, err := body.Write(data); err != nil {
		return errors.Join(fmt.Errorf("write the mail: %w", err), body.Close())
	}
	if err := body.Close(); err != nil {
		return fmt.Errorf("finish the mail: %w", err)
	}
	return nil
}

func (s *emailSender) Send(ctx context.Context, message Message) error {
	if s.settings.HideLogLines {
		message = message.WithoutLines()
	}
	data, err := s.compose(message)
	if err != nil {
		return err
	}
	client, err := s.connect(ctx)
	if err != nil {
		return fmt.Errorf("mail server %s: %w", s.settings.Host, err)
	}
	if err := s.transmit(client, data); err != nil {
		return errors.Join(fmt.Errorf("mail server %s: %w", s.settings.Host, err), client.Close())
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("mail server %s: say goodbye: %w", s.settings.Host, err)
	}
	return nil
}
