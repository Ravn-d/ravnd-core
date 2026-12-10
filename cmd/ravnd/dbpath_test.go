package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func statWith(results map[string]error) func(string) error {
	return func(path string) error {
		if err, ok := results[path]; ok {
			return err
		}
		return fs.ErrNotExist
	}
}

func TestResolveDBPath(t *testing.T) {
	installed := statWith(map[string]error{systemDataDir: nil})
	locked := statWith(map[string]error{systemDataDir: fs.ErrPermission})
	absent := statWith(nil)

	cases := []struct {
		name string
		in   dbPathInputs
		want string
	}{
		{"a flag wins over everything", dbPathInputs{current: "/srv/x.db", env: "/env/y.db", stat: installed}, "/srv/x.db"},
		{"the environment wins over an installed server", dbPathInputs{current: defaultDBPath, env: "/env/y.db", stat: installed}, "/env/y.db"},
		{"an installed server is found from any folder", dbPathInputs{current: defaultDBPath, stat: installed}, systemDBPath},
		{"an installed server that this user cannot read is still chosen", dbPathInputs{current: defaultDBPath, stat: locked}, systemDBPath},
		{"with no installed server the local file is used", dbPathInputs{current: defaultDBPath, stat: absent}, defaultDBPath},
	}
	for _, c := range cases {
		if got := resolveDBPath(c.in); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestOpenProviderExplainsAPermissionProblem(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every folder")
	}
	locked := filepath.Join(t.TempDir(), "service")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatalf("make folder: %v", err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatalf("lock folder: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(locked, 0o700); err != nil {
			t.Errorf("unlock folder: %v", err)
		}
	})
	previous := dbPath
	dbPath = filepath.Join(locked, "ravnd.db")
	t.Cleanup(func() { dbPath = previous })

	_, err := openProvider(t.Context(), false)
	if err == nil || !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "sudo") {
		t.Fatalf("want a permission error that says to use sudo, got %v", err)
	}
}
