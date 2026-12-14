package sigma_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/logparse"
	"github.com/Ravn-d/ravnd-core/internal/sigma"
)

const nohupRule = `
title: Nohup Execution
id: e4ffe466-6ff8-48d4-94bd-e32d1a6061e2
status: test
description: Detects usage of nohup
author: Christopher Peacock
logsource:
    product: linux
    category: process_creation
detection:
    selection:
        Image|endswith: '/nohup'
    filter_backup:
        User: backup
    condition: selection and not filter_backup
level: medium
`

func programRun(exe, user string) logparse.Event {
	return logparse.Event{
		ClassUID: logparse.ClassProcessActivity,
		Username: user,
		Parsed:   map[string]string{"exe": exe},
	}
}

func TestConvertMakesARuleThatTheEngineLoadsAndMatches(t *testing.T) {
	converted, err := sigma.Convert([]byte(nohupRule))
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	rule := converted.Rule
	if converted.ID != "sigma-nohup-execution" || rule.Origin != detect.OriginSigma || rule.Author != "Christopher Peacock" {
		t.Fatalf("id %q origin %q author %q, want the Sigma title as id, origin sigma and the author kept", converted.ID, rule.Origin, rule.Author)
	}
	if !rule.Matches(programRun("/usr/bin/NOHUP", "operator")) {
		t.Fatal("the rule must match a program whose path ends in /nohup, in any letter case")
	}
	if rule.Matches(programRun("/usr/bin/nohup", "backup")) {
		t.Fatal("the filter for the user backup must stop the match")
	}
	if rule.Matches(programRun("/usr/bin/ls", "operator")) {
		t.Fatal("the rule must not match another program")
	}
}

func TestConvertRefusesWhatItCannotExpress(t *testing.T) {
	cases := map[string]struct {
		change func(string) string
		want   error
	}{
		"a rule for Windows":       {replace("product: linux", "product: windows"), sigma.ErrNotProgramRun},
		"a deprecated rule":        {replace("status: test", "status: deprecated"), sigma.ErrRetired},
		"a field ravnd lacks":      {replace("Image|endswith", "ParentImage|endswith"), sigma.ErrUnsupported},
		"a condition with or":      {replace("selection and not filter_backup", "selection or filter_backup"), sigma.ErrUnsupported},
		"a modifier ravnd lacks":   {replace("Image|endswith", "Image|base64"), sigma.ErrUnsupported},
		"a selection that is gone": {replace("selection and not filter_backup", "missing"), sigma.ErrUnsupported},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := sigma.Convert([]byte(c.change(nohupRule)))
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func replace(old, with string) func(string) string {
	return func(text string) string { return strings.Replace(text, old, with, 1) }
}
