//go:build !linux && !darwin

package main

func diskFreeBytes(string) (int64, bool) {
	return 0, false
}
