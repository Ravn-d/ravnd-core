package smtptest_test

import (
	"fmt"
	"net/smtp"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/smtptest"
)

func TestServerKeepsWhatAClientSends(t *testing.T) {
	server, err := smtptest.Start(smtptest.Options{})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() {
		if err := server.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	addr := fmt.Sprintf("%s:%d", server.Host(), server.Port())
	body := []byte("Subject: hello\r\n\r\nfirst line\r\n.starts with a dot\r\n")
	if err := smtp.SendMail(addr, nil, "from@example.lan", []string{"to@example.lan"}, body); err != nil {
		t.Fatalf("send: %v", err)
	}
	mails := server.Mails()
	if len(mails) != 1 || mails[0].From != "from@example.lan" || len(mails[0].To) != 1 || mails[0].To[0] != "to@example.lan" {
		t.Fatalf("want one mail with its envelope, got %+v", mails)
	}
	if !strings.Contains(mails[0].Data, "Subject: hello") || !strings.Contains(mails[0].Data, "\n.starts with a dot\n") {
		t.Fatalf("the data must arrive unchanged, got %q", mails[0].Data)
	}
}
