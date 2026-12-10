package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

const (
	defaultDBPath = "./data/ravnd.db"
	systemDataDir = "/var/lib/ravnd"
	systemDBPath  = systemDataDir + "/ravnd.db"
	dbPathEnv     = "RAVND_DB"
)

type dbPathInputs struct {
	current string
	env     string
	stat    func(string) error
}

func resolveDBPath(in dbPathInputs) string {
	if in.current != defaultDBPath {
		return in.current
	}
	if in.env != "" {
		return in.env
	}
	if err := in.stat(systemDataDir); err == nil || errors.Is(err, fs.ErrPermission) {
		return systemDBPath
	}
	return defaultDBPath
}

func statPath(path string) error {
	_, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("database path: %w", err)
	}
	return nil
}

func prepareDatabaseAccess(_ *cobra.Command, _ []string) error {
	dbPath = resolveDBPath(dbPathInputs{current: dbPath, env: os.Getenv(dbPathEnv), stat: statPath})
	return runAsDatabaseOwner(dbPath)
}

func checkDatabaseFolder(path string) error {
	if err := statPath(path); errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("the database in %s belongs to the ravnd service; run this command with sudo: %w", filepath.Dir(path), err)
	}
	return nil
}
