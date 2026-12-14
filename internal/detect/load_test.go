package detect_test

import (
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

const validMatch = `
id: sudo-not-in-sudoers
version: 1
title: sudo refused
severity: medium
kind: match
match:
  class_uid: 3003
  status_id: 2
  process: sudo
group_by: [host, user]
tests:
  fires:
    - lines: ["Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash"]
  silent:
    - lines: ["Dec  7 10:06:40 web01 sudo:   deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx"]
`

const validThreshold = `
id: ssh-brute-force
version: 2
title: SSH brute force
severity: high
kind: threshold
match:
  class_uid: 3002
  status_id: [2]
  process: [sshd, dropbear]
group_by: [source_ip, host]
threshold:
  count: 5
  within: 5m
tests:
  fires:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Failed password for root from 203.0.113.7 port 50001 ssh2"]
  silent:
    - lines: ["Dec  8 22:41:49 web01 sshd[1]: Accepted publickey for deploy from 192.0.2.10 port 50002 ssh2"]
`

func load(t *testing.T, files map[string]string) ([]detect.Rule, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return detect.Load(fsys, "test")
}

func TestLoadReadsValidRules(t *testing.T) {
	rules, err := load(t, map[string]string{"a.yaml": validMatch, "sub/b.yml": validThreshold, "notes.txt": "ignored"})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(rules) != 2 || rules[0].ID != "ssh-brute-force" || rules[1].ID != "sudo-not-in-sudoers" {
		t.Fatalf("want 2 rules sorted by id, got %+v", rules)
	}
	brute := rules[0]
	if brute.Kind != detect.KindThreshold || brute.Threshold.Count != 5 || brute.Threshold.Within.Std() != 5*time.Minute {
		t.Errorf("threshold not read: %+v", brute.Threshold)
	}
	if len(brute.Match.Process.Equals) != 2 || len(brute.Match.ClassUID) != 1 || brute.Match.ClassUID[0] != 3002 {
		t.Errorf("a field accepts one value or a list; got %+v", brute.Match)
	}
	if brute.Source != "test" {
		t.Errorf("source %q, want test", brute.Source)
	}
	if id, err := brute.SeverityID(); err != nil || id != 4 {
		t.Errorf("severity high must map to OCSF 4, got %d, %v", id, err)
	}
}

func TestLoadRefusesBadRules(t *testing.T) {
	cases := map[string]struct{ body, want string }{
		"misspelled key":         {strings.Replace(validThreshold, "threshold:\n", "treshold:\n", 1), "treshold"},
		"bad id":                 {strings.Replace(validMatch, "id: sudo-not-in-sudoers", "id: Sudo Refused", 1), "lower-case words"},
		"missing version":        {strings.Replace(validMatch, "version: 1\n", "", 1), "version must be 1 or more"},
		"unknown severity":       {strings.Replace(validMatch, "severity: medium", "severity: scary", 1), "must be one of info, low, medium, high, critical"},
		"unknown kind":           {strings.Replace(validMatch, "kind: match", "kind: sequence", 1), "must be match, threshold or first_seen"},
		"empty match":            {strings.Replace(validMatch, "  class_uid: 3003\n  status_id: 2\n  process: sudo\n", "  {}\n", 1), "fire on every event"},
		"no silent test":         {validMatch[:strings.Index(validMatch, "  silent:")], "tests.silent is empty"},
		"no fires test":          {strings.Replace(validMatch, "  fires:\n    - lines: [\"Dec  7 10:07:30 web01 sudo:    alice : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash\"]\n", "", 1), "tests.fires is empty"},
		"threshold on match":     {strings.Replace(validThreshold, "kind: threshold", "kind: match", 1), "match rule cannot have a threshold"},
		"threshold missing":      {strings.Replace(validMatch, "kind: match", "kind: threshold", 1), "needs a threshold"},
		"threshold count one":    {strings.Replace(validThreshold, "count: 5", "count: 1", 1), "count must be 2 or more"},
		"threshold bad duration": {strings.Replace(validThreshold, "within: 5m", "within: soon", 1), "not a duration"},
		"threshold no group":     {strings.Replace(validThreshold, "group_by: [source_ip, host]\n", "", 1), "needs group_by"},
		"unknown group field":    {strings.Replace(validThreshold, "group_by: [source_ip, host]", "group_by: [colour]", 1), `group_by field "colour"`},
		"distinct in group":      {strings.Replace(validThreshold, "within: 5m", "within: 5m\n  distinct: host", 1), "also in group_by"},
		"not yaml":               {"id: [unclosed", "parse"},
	}
	for name, c := range cases {
		_, err := load(t, map[string]string{"rule.yaml": c.body})
		if err == nil {
			t.Errorf("%s: the rule was accepted", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "rule.yaml") {
			t.Errorf("%s: want an error naming rule.yaml and %q, got: %v", name, c.want, err)
		}
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	bad := strings.Replace(strings.Replace(validMatch, "severity: medium", "severity: scary", 1), "version: 1", "version: 0", 1)
	_, err := load(t, map[string]string{"one.yaml": bad, "two.yaml": "id: [unclosed"})
	if err == nil {
		t.Fatal("bad rules were accepted")
	}
	for _, want := range []string{"one.yaml", "two.yaml", "version must be 1 or more", "severity"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q so every problem can be fixed in one pass: %v", want, err)
		}
	}
}

func TestLoadRefusesDuplicateIDs(t *testing.T) {
	_, err := load(t, map[string]string{"a.yaml": validMatch, "b.yaml": validMatch})
	if err == nil || !strings.Contains(err.Error(), "already used by") {
		t.Fatalf("want a duplicate id error, got %v", err)
	}
}

func TestMergeLetsALaterSourceReplaceARule(t *testing.T) {
	base, err := load(t, map[string]string{"a.yaml": validMatch, "b.yaml": validThreshold})
	if err != nil {
		t.Fatalf("load base: %v", err)
	}
	fsys := fstest.MapFS{"mine.yaml": &fstest.MapFile{Data: []byte(strings.Replace(validThreshold, "count: 5", "count: 20", 1))}}
	override, err := detect.Load(fsys, "rules-dir")
	if err != nil {
		t.Fatalf("load override: %v", err)
	}
	merged := detect.Merge(base, override)
	if len(merged) != 2 {
		t.Fatalf("want 2 rules after merge, got %d", len(merged))
	}
	if merged[0].ID != "ssh-brute-force" || merged[0].Threshold.Count != 20 || merged[0].Source != "rules-dir" {
		t.Errorf("the rules-dir copy must replace the built-in one: %+v", merged[0])
	}
	if merged[1].Source != "test" {
		t.Errorf("untouched rules keep their source: %+v", merged[1])
	}
}
