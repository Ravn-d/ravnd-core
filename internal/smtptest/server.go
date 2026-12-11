package smtptest

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
)

type Mail struct {
	From string
	To   []string
	Auth string
	Data string
}

type Options struct {
	OfferAuth       bool
	RefuseRecipient bool
}

type Server struct {
	listener net.Listener
	options  Options
	done     chan struct{}
	mu       sync.Mutex
	mails    []Mail
	problems []error
}

func Start(options Options) (*Server, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen: %w", err)
	}
	s := &Server{listener: listener, options: options, done: make(chan struct{})}
	go s.accept()
	return s, nil
}

func (s *Server) Host() string {
	return "127.0.0.1"
}

func (s *Server) Port() int {
	addr, ok := s.listener.Addr().(*net.TCPAddr)
	if !ok {
		return 0
	}
	return addr.Port
}

func (s *Server) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mail{}, s.mails...)
}

func (s *Server) Close() error {
	err := s.listener.Close()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.problems = append(s.problems, fmt.Errorf("close listener: %w", err))
	}
	return errors.Join(s.problems...)
}

func (s *Server) accept() {
	defer close(s.done)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.serve(conn)
	}
}

type session struct {
	rw   *bufio.ReadWriter
	mail Mail
}

func (c *session) say(line string) error {
	if _, err := c.rw.WriteString(line + "\r\n"); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := c.rw.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	return nil
}

func (c *session) line() (string, error) {
	text, err := c.rw.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	return strings.TrimRight(text, "\r\n"), nil
}

var errQuit = errors.New("quit")

func (s *Server) serve(conn net.Conn) {
	c := &session{rw: bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))}
	err := c.say("220 smtptest ready")
	for err == nil {
		var text string
		if text, err = c.line(); err == nil {
			err = s.handle(c, text)
		}
	}
	if closeErr := conn.Close(); closeErr != nil {
		s.mu.Lock()
		s.problems = append(s.problems, fmt.Errorf("close connection: %w", closeErr))
		s.mu.Unlock()
	}
}

func (s *Server) handle(c *session, text string) error {
	verb := strings.ToUpper(text)
	switch {
	case strings.HasPrefix(verb, "EHLO"):
		return s.greet(c)
	case strings.HasPrefix(verb, "AUTH PLAIN"):
		c.mail.Auth = strings.TrimSpace(text[len("AUTH PLAIN"):])
		return c.say("235 authenticated")
	case strings.HasPrefix(verb, "MAIL FROM:"):
		c.mail.From = address(text)
		return c.say("250 ok")
	case strings.HasPrefix(verb, "RCPT TO:"):
		if s.options.RefuseRecipient {
			return c.say("550 no such user here")
		}
		c.mail.To = append(c.mail.To, address(text))
		return c.say("250 ok")
	case verb == "DATA":
		return s.data(c)
	case verb == "QUIT":
		if err := c.say("221 bye"); err != nil {
			return err
		}
		return errQuit
	}
	return c.say("502 command not implemented")
}

func (s *Server) greet(c *session) error {
	if !s.options.OfferAuth {
		return c.say("250 smtptest")
	}
	if err := c.say("250-smtptest"); err != nil {
		return err
	}
	return c.say("250 AUTH PLAIN")
}

func (s *Server) data(c *session) error {
	if err := c.say("354 go ahead"); err != nil {
		return err
	}
	var body strings.Builder
	for {
		text, err := c.line()
		if err != nil {
			return err
		}
		if text == "." {
			break
		}
		body.WriteString(strings.TrimPrefix(text, ".") + "\n")
	}
	c.mail.Data = body.String()
	s.mu.Lock()
	s.mails = append(s.mails, c.mail)
	s.mu.Unlock()
	c.mail = Mail{}
	return c.say("250 accepted")
}

func address(text string) string {
	_, rest, _ := strings.Cut(text, ":")
	rest = strings.TrimSpace(rest)
	if end := strings.Index(rest, ">"); strings.HasPrefix(rest, "<") && end > 0 {
		return rest[1:end]
	}
	return rest
}
