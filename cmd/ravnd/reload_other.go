//go:build !unix

package main

import "os"

func reloadRequests() (requests <-chan os.Signal, release func()) {
	return nil, func() {}
}
