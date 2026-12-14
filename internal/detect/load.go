package detect

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"

	"go.yaml.in/yaml/v3"
)

func Load(fsys fs.FS, source string) ([]Rule, error) {
	var rules []Rule
	var problems []error
	seen := map[string]string{}

	walkErr := fs.WalkDir(fsys, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		ext := path.Ext(name)
		if entry.IsDir() || (ext != ".yaml" && ext != ".yml") {
			return nil
		}
		rule, err := loadFile(fsys, name, source)
		if err != nil {
			problems = append(problems, fmt.Errorf("%s: %w", name, err))
			return nil
		}
		if first, dup := seen[rule.ID]; dup {
			problems = append(problems, fmt.Errorf("%s: rule id %q is already used by %s", name, rule.ID, first))
			return nil
		}
		seen[rule.ID] = name
		rules = append(rules, rule)
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("read rules from %s: %w", source, walkErr)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules, nil
}

func loadFile(fsys fs.FS, name, source string) (Rule, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return Rule{}, fmt.Errorf("read: %w", err)
	}
	rule, err := ParseRule(data)
	rule.Source = source
	rule.File = name
	return rule, err
}

func ParseRule(data []byte) (Rule, error) {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var rule Rule
	if err := decoder.Decode(&rule); err != nil {
		return Rule{}, fmt.Errorf("parse: %w", err)
	}
	if err := rule.Validate(); err != nil {
		return Rule{}, err
	}
	return rule, nil
}

func Merge(base, override []Rule) []Rule {
	byID := make(map[string]Rule, len(base)+len(override))
	for _, r := range base {
		byID[r.ID] = r
	}
	for _, r := range override {
		byID[r.ID] = r
	}
	merged := make([]Rule, 0, len(byID))
	for _, r := range byID {
		merged = append(merged, r)
	}
	sort.Slice(merged, func(i, j int) bool { return merged[i].ID < merged[j].ID })
	return merged
}
