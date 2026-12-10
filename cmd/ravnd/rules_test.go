package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const ownRule = `
id: sudo-not-in-sudoers
version: 7
title: my stricter copy
severity: high
kind: match
match:
  process: sudo
  message_contains: "NOT in sudoers"
tests:
  fires:
    - lines: ["Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"]
  silent:
    - lines: ["Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"]
`

func runRules(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	rootCmd.SetOut(&out)
	rootCmd.SetErr(&out)
	rootCmd.SetArgs(append([]string{"rules"}, args...))
	t.Cleanup(func() {
		rulesDir = ""
		outputFormat = "json"
		rootCmd.SetArgs(nil)
	})
	err := rootCmd.Execute()
	return out.String(), err
}

func writeRule(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatalf("write rule: %v", err)
	}
}

func TestRulesListShowsBuiltinRules(t *testing.T) {
	out, err := runRules(t, "list", "-o", "table")
	if err != nil {
		t.Fatalf("rules list: %v\n%s", err, out)
	}
	if !strings.Contains(out, "sudo-not-in-sudoers") || !strings.Contains(out, "built-in") {
		t.Fatalf("built-in rule missing from the list:\n%s", out)
	}
}

func TestRulesDirReplacesABuiltinRule(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "sudo-not-in-sudoers.yaml", ownRule)

	out, err := runRules(t, "list", "-o", "table", "--rules-dir", dir)
	if err != nil {
		t.Fatalf("rules list: %v\n%s", err, out)
	}
	var row string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "sudo-not-in-sudoers ") {
			row = l
		}
	}
	if !strings.Contains(row, "my stricter copy") || strings.Contains(row, "built-in") {
		t.Fatalf("the rule from --rules-dir must replace the built-in one:\n%s", out)
	}
	if !strings.Contains(out, "built-in") {
		t.Fatalf("the other built-in rules must stay in effect:\n%s", out)
	}
}

func TestRulesValidateFailsOnABrokenRule(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "broken.yaml", "id: broken\n")

	out, err := runRules(t, "validate", "--rules-dir", dir)
	if err == nil {
		t.Fatalf("a broken rule passed validation:\n%s", out)
	}
	for _, want := range []string{"broken.yaml", "tests.silent is empty", "match is empty"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("validation error should mention %q: %v", want, err)
		}
	}
}

func TestRulesValidateAcceptsTheBuiltinRules(t *testing.T) {
	out, err := runRules(t, "validate")
	if err != nil {
		t.Fatalf("built-in rules failed validation: %v", err)
	}
	if !strings.Contains(out, "valid") {
		t.Fatalf("no confirmation printed: %q", out)
	}
}
