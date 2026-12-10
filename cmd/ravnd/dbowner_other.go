//go:build !linux

package main

func runAsDatabaseOwner(_ string) error {
	return nil
}
