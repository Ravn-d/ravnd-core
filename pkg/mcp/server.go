package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

type TransportType string

const (
	TransportStdio TransportType = "stdio"
	TransportHTTP  TransportType = "http"
)

type ServerConfig struct {
	Transport TransportType
	ReadOnly  bool
	Port      int
}

type Server struct {
	config  ServerConfig
	handler *Handler
	mu      sync.RWMutex
	running bool
}

func NewServer(handler *Handler, cfg ServerConfig) *Server {
	return &Server{
		config:  cfg,
		handler: handler,
	}
}

func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return fmt.Errorf("server already running")
	}
	s.running = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.running = false
		s.mu.Unlock()
	}()

	switch s.config.Transport {
	case TransportStdio:
		return s.serveStdio(ctx)
	case TransportHTTP:
		return s.serveHTTP(ctx)
	default:
		return fmt.Errorf("unsupported transport: %s", s.config.Transport)
	}
}

func (s *Server) serveStdio(ctx context.Context) error {
	reader := bufio.NewReader(os.Stdin)
	writer := bufio.NewWriter(os.Stdout)

	for {
		select {
		case <-ctx.Done():
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("Server.serveStdio: %w", err)
			}
			return nil
		default:
		}

		line, err := reader.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read error: %w", err)
		}

		if err := s.handleLine(ctx, writer, line); err != nil {
			return err
		}
	}
}

func (s *Server) handleLine(ctx context.Context, writer *bufio.Writer, line []byte) error {
	if len(line) == 0 {
		return nil
	}
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		return s.writeResponse(writer, &Response{
			JSONRPC: "2.0",
			Error:   NewError(ErrorParseError, "Parse error"),
			ID:      nil,
		})
	}
	return s.writeResponse(writer, s.handler.Handle(ctx, &req))
}

func (s *Server) writeResponse(w *bufio.Writer, resp *Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("encode response: %w", err)
	}
	if _, err := w.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("write response: %w", err)
	}
	if err := w.Flush(); err != nil {
		return fmt.Errorf("flush response: %w", err)
	}
	return nil
}

func (s *Server) serveHTTP(ctx context.Context) error {
	return fmt.Errorf("HTTP+SSE transport not yet implemented")
}

func (s *Server) IsReadOnly() bool {
	return s.config.ReadOnly
}
