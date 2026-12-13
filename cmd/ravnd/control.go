package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	controlSocket     = "control.sock"
	controlRulesPath  = "/rules"
	controlReloadPath = "/rules/reload"
	controlSocketMode = 0o600
	controlWait       = 3 * time.Minute
	controlHeaderWait = 10 * time.Second
	controlStopWait   = 5 * time.Second
)

var errNoServer = errors.New("no running ravnd server was found for this database")

func controlSocketPath() string {
	return filepath.Join(filepath.Dir(dbPath), controlSocket)
}

func writeReport(w http.ResponseWriter, logger *log.Logger, report rulesReport) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(report); err != nil {
		logger.Printf("control: write response: %v", err)
	}
}

func controlHandler(app *App, logger *log.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+controlRulesPath, func(w http.ResponseWriter, _ *http.Request) {
		writeReport(w, logger, app.RulesReport())
	})
	mux.HandleFunc("POST "+controlReloadPath, func(w http.ResponseWriter, r *http.Request) {
		if _, err := app.ReloadRules(r.Context()); err != nil {
			logger.Printf("control: a reload was asked for and failed")
		}
		writeReport(w, logger, app.RulesReport())
	})
	return mux
}

func listenOnControlSocket(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("remove the old control socket: %w", err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("open the control socket %s: %w", path, err)
	}
	if err := os.Chmod(path, controlSocketMode); err != nil {
		return nil, errors.Join(fmt.Errorf("protect the control socket: %w", err), listener.Close())
	}
	return listener, nil
}

func serveControl(app *App, logger *log.Logger) (stop func(), err error) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	listener, err := listenOnControlSocket(controlSocketPath())
	if err != nil {
		return nil, err
	}
	server := &http.Server{Handler: controlHandler(app, logger), ReadHeaderTimeout: controlHeaderWait}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf("control: %v", err)
		}
	}()
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), controlStopWait)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			logger.Printf("control: stop: %v", err)
		}
		<-done
	}, nil
}

func askControl(ctx context.Context, method, path string) (report rulesReport, err error) {
	socket := controlSocketPath()
	client := &http.Client{
		Timeout: controlWait,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, method, "http://ravnd"+path, nil)
	if err != nil {
		return rulesReport{}, fmt.Errorf("build the request to the server: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		var dial *net.OpError
		if errors.As(err, &dial) && dial.Op == "dial" {
			return rulesReport{}, fmt.Errorf("%w (nothing answers on %s)", errNoServer, socket)
		}
		return rulesReport{}, fmt.Errorf("ask the running server: %w", err)
	}
	defer closer.Join(&err, resp.Body, "response body")
	if resp.StatusCode != http.StatusOK {
		return rulesReport{}, fmt.Errorf("the running server answered %s with status %d", path, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&report); err != nil {
		return rulesReport{}, fmt.Errorf("read the answer of the running server: %w", err)
	}
	return report, nil
}
