//go:build unix

package main

import (
	"syscall"
	"testing"
	"time"
)

func TestHangupSignalReloadsTheRules(t *testing.T) {
	b := newBench(t, false)
	stop := serveReloadSignals(t.Context(), b.app, nil)
	t.Cleanup(stop)
	builtin := len(b.app.detector.Rules())
	b.addRule(t, "ssh-root-password-login.yaml", rootLoginRule)

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("send the signal: %v", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for len(b.app.detector.Rules()) != builtin+1 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if got := len(b.app.detector.Rules()); got != builtin+1 {
		t.Fatalf("the signal must make the server load %d rules, it has %d", builtin+1, got)
	}
	if status := b.app.RulesStatus(); status.Rules != builtin+1 || status.Error != "" {
		t.Fatalf("the status must record the reload, got %+v", status)
	}
}
