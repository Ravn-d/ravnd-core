//go:build unix

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func reloadRequests() (requests <-chan os.Signal, release func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch, func() { signal.Stop(ch) }
}
