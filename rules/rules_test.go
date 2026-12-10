package rules_test

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/rules"
)

func TestBuiltinRulesAreValid(t *testing.T) {
	loaded, err := detect.Load(rules.Builtin, "builtin")
	if err != nil {
		t.Fatalf("built-in rules do not load:\n%v", err)
	}
	if len(loaded) == 0 {
		t.Fatal("no built-in rules were found")
	}
}

func TestEachRuleFileIsNamedAfterItsID(t *testing.T) {
	loaded, err := detect.Load(rules.Builtin, "builtin")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	ids := map[string]bool{}
	for _, r := range loaded {
		ids[r.ID] = true
	}
	entries, err := fs.ReadDir(rules.Builtin, ".")
	if err != nil {
		t.Fatalf("list rules: %v", err)
	}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".yaml")
		if !ids[id] {
			t.Errorf("%s does not hold a rule with id %q; name each file after its rule", entry.Name(), id)
		}
	}
}

func TestEachBuiltinRulePassesItsOwnTests(t *testing.T) {
	loaded, err := detect.Load(rules.Builtin, "builtin")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, rule := range loaded {
		if err := detect.RunTests(t.Context(), rule); err != nil {
			t.Errorf("%v", err)
		}
	}
}
