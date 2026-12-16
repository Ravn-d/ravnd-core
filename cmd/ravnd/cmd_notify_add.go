package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/notify"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

var (
	notifyMinSeverity string
	notifyNoLogLines  bool

	notifyURL    string
	notifyFormat string

	notifyTo               []string
	notifyFrom             string
	notifySMTPHost         string
	notifySMTPPort         int
	notifySMTPSecurity     string
	notifySMTPUser         string
	notifySMTPPasswordFile string
)

var notifyAddWebhookCmd = &cobra.Command{
	Use:   "webhook",
	Short: "Send new alerts to a web address (ntfy, Slack, Discord, Alertmanager, your own service)",
	Long: `ravnd sends an HTTP POST to the address for each new alert.

Formats:
  json   the alert as a JSON object, with a ready-made "text" field
  text   plain text with a Title header; this is what ntfy expects
  slack  {"text": "..."}; for Slack, and for Discord with /slack at the end
         of the webhook address
  alertmanager  the alert for Prometheus Alertmanager; the address ends with
         /api/v2/alerts, for example http://alertmanager:9093/api/v2/alerts

The address is often a secret. Leave out --url and the command asks for it,
so that it does not end up in the shell history or in the login log.`,
	Example: `  sudo ravnd notify add webhook --format text
  sudo ravnd notify add webhook --url https://ntfy.example.lan/alerts --format text
  sudo ravnd notify add webhook --format slack --min-severity high`,
	Args: cobra.NoArgs,
	RunE: runNotifyAddWebhook,
}

var notifyAddEmailCmd = &cobra.Command{
	Use:   "email",
	Short: "Send new alerts as mail through a mail server (SMTP)",
	Long: `ravnd logs in to a mail server and sends one mail for each new alert. You
need the name of the mail server, and usually a user name and a password for
it; your mail provider calls these the SMTP settings.

Security:
  starttls  the usual choice, on port 587
  tls       encrypted from the first byte, on port 465
  none      no encryption; only allowed to a mail server on this machine

The password is never a command-line option. The command asks for it, or
reads it from the file you name with --smtp-password-file. It is stored in
the ravnd database, which only the ravnd user can read.`,
	Example: `  sudo ravnd notify add email --to you@example.com --from ravnd@example.com \
      --smtp-host smtp.example.com --smtp-user ravnd@example.com
  sudo ravnd notify add email --to you@example.com --to oncall@example.com \
      --from ravnd@example.com --smtp-host smtp.example.com --smtp-port 465 \
      --smtp-security tls --smtp-user ravnd --smtp-password-file /root/smtp-password`,
	Args: cobra.NoArgs,
	RunE: runNotifyAddEmail,
}

func init() {
	for _, cmd := range []*cobra.Command{notifyAddWebhookCmd, notifyAddEmailCmd} {
		cmd.Flags().StringVar(&notifyMinSeverity, "min-severity", "medium", "send alerts of this severity and higher: info, low, medium, high or critical")
		cmd.Flags().BoolVar(&notifyNoLogLines, "no-log-lines", false, "do not put log lines into the messages")
	}
	web := notifyAddWebhookCmd.Flags()
	web.StringVar(&notifyURL, "url", "", "the web address; leave it out to be asked for it")
	web.StringVar(&notifyFormat, "format", notify.FormatJSON, "json, text, slack or alertmanager")

	mail := notifyAddEmailCmd.Flags()
	mail.StringSliceVar(&notifyTo, "to", nil, "who gets the mail; repeat it for several addresses")
	mail.StringVar(&notifyFrom, "from", "", "the sender address that the mail server accepts from you")
	mail.StringVar(&notifySMTPHost, "smtp-host", "", "the name of the mail server")
	mail.IntVar(&notifySMTPPort, "smtp-port", 587, "the port of the mail server")
	mail.StringVar(&notifySMTPSecurity, "smtp-security", notify.SecurityStartTLS, "starttls, tls or none")
	mail.StringVar(&notifySMTPUser, "smtp-user", "", "the user name for the mail server, if it needs a login")
	mail.StringVar(&notifySMTPPasswordFile, "smtp-password-file", "", "a file with the password; without it the command asks")

	notifyAddCmd.AddCommand(notifyAddWebhookCmd, notifyAddEmailCmd)
}

func readLine(in io.Reader) (string, error) {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read the answer: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func readSecret(in io.Reader) (string, error) {
	file, isFile := in.(*os.File)
	if !isFile || !term.IsTerminal(int(file.Fd())) {
		return readLine(in)
	}
	secret, err := term.ReadPassword(int(file.Fd()))
	if err != nil {
		return "", fmt.Errorf("read the answer: %w", err)
	}
	return strings.TrimSpace(string(secret)), nil
}

func askForAddress(in io.Reader, w *textout.Writer) (string, error) {
	w.Printf("Address of the webhook: ")
	address, err := readLine(in)
	if err != nil {
		return "", err
	}
	if address == "" {
		return "", errors.New("no address was given: use --url, or type it when the command asks")
	}
	w.Println("")
	return address, nil
}

func smtpPassword(in io.Reader, w *textout.Writer) (string, error) {
	if notifySMTPUser == "" {
		return "", nil
	}
	if notifySMTPPasswordFile != "" {
		data, err := os.ReadFile(notifySMTPPasswordFile)
		if err != nil {
			return "", fmt.Errorf("read the password file: %w", err)
		}
		return strings.TrimSpace(string(data)), nil
	}
	w.Printf("Password of %s at %s (it is not shown): ", notifySMTPUser, notifySMTPHost)
	password, err := readSecret(in)
	if err != nil {
		return "", err
	}
	w.Println("")
	if password == "" {
		return "", errors.New("no password was given: type it when the command asks, or use --smtp-password-file")
	}
	return password, nil
}

func addChannel(cmd *cobra.Command, w *textout.Writer, channel notify.Channel) (err error) {
	channel.MinSeverity = notifyMinSeverity
	provider, store, err := openNotifyStore(cmd.Context())
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	added, err := store.Add(cmd.Context(), channel)
	if err != nil {
		return err
	}
	w.Printf("Added channel %s: new alerts of severity %s and higher go to %s.\n", added.ID, added.MinSeverity, added.Target())
	w.Printf("Check that it works: sudo ravnd notify test %s\n", added.ID)
	return nil
}

func runNotifyAddWebhook(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	address := notifyURL
	if address == "" {
		if address, err = askForAddress(cmd.InOrStdin(), w); err != nil {
			return err
		}
	}
	return addChannel(cmd, w, notify.Channel{
		Kind:    notify.KindWebhook,
		Webhook: notify.WebhookSettings{URL: address, Format: notifyFormat, HideLogLines: notifyNoLogLines},
	})
}

func runNotifyAddEmail(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	password, err := smtpPassword(cmd.InOrStdin(), w)
	if err != nil {
		return err
	}
	return addChannel(cmd, w, notify.Channel{
		Kind: notify.KindEmail,
		Email: notify.EmailSettings{
			Host: notifySMTPHost, Port: notifySMTPPort, Security: notifySMTPSecurity,
			Username: notifySMTPUser, Password: password,
			From: notifyFrom, To: notifyTo, HideLogLines: notifyNoLogLines,
		},
	})
}
