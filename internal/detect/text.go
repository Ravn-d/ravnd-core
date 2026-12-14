package detect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const textOperators = "equals, contains, contains_all, startswith, endswith, regex or ignore_case"

type Text struct {
	Equals      Strings
	Contains    Strings
	ContainsAll Strings
	StartsWith  Strings
	EndsWith    Strings
	Regex       Strings
	IgnoreCase  bool
	patterns    []*regexp.Regexp
}

func (t Text) IsEmpty() bool {
	return len(t.Equals)+len(t.Contains)+len(t.ContainsAll)+len(t.StartsWith)+len(t.EndsWith)+len(t.Regex) == 0
}

func (t *Text) UnmarshalYAML(node *yaml.Node) error {
	*t = Text{}
	if node.Kind != yaml.MappingNode {
		return t.Equals.UnmarshalYAML(node)
	}
	lists := map[string]*Strings{
		"equals":       &t.Equals,
		"contains":     &t.Contains,
		"contains_all": &t.ContainsAll,
		"startswith":   &t.StartsWith,
		"endswith":     &t.EndsWith,
		"regex":        &t.Regex,
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Value == "ignore_case" {
			if err := value.Decode(&t.IgnoreCase); err != nil {
				return fmt.Errorf("line %d: ignore_case must be true or false: %w", value.Line, err)
			}
			continue
		}
		list, known := lists[key.Value]
		if !known {
			return fmt.Errorf("line %d: %q is not an operator; use %s", key.Line, key.Value, textOperators)
		}
		if err := list.UnmarshalYAML(value); err != nil {
			return err
		}
	}
	if err := t.prepare(); err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	return nil
}

func (t *Text) prepare() error {
	if t.IsEmpty() {
		return errors.New("no operator is set; use " + textOperators)
	}
	for _, list := range []Strings{t.Contains, t.ContainsAll, t.StartsWith, t.EndsWith, t.Regex} {
		if slices.Contains(list, "") {
			return errors.New("an empty text matches every event")
		}
	}
	for _, list := range []Strings{t.Equals, t.Contains, t.ContainsAll, t.StartsWith, t.EndsWith} {
		for i := range list {
			list[i] = t.fold(list[i])
		}
	}
	for _, expr := range t.Regex {
		if t.IgnoreCase {
			expr = "(?i)" + expr
		}
		pattern, err := regexp.Compile(expr)
		if err != nil {
			return fmt.Errorf("regex %q: %w", expr, err)
		}
		t.patterns = append(t.patterns, pattern)
	}
	return nil
}

func (t Text) fold(value string) string {
	if t.IgnoreCase {
		return strings.ToLower(value)
	}
	return value
}

func (t Text) matches(got string) bool {
	got = t.fold(got)
	return (len(t.Equals) == 0 || slices.Contains(t.Equals, got)) &&
		anyPart(t.Contains, got, strings.Contains) &&
		anyPart(t.StartsWith, got, strings.HasPrefix) &&
		anyPart(t.EndsWith, got, strings.HasSuffix) &&
		t.containsAll(got) &&
		t.anyPattern(got)
}

func (t Text) containsAll(got string) bool {
	for _, part := range t.ContainsAll {
		if !strings.Contains(got, part) {
			return false
		}
	}
	return true
}

func (t Text) anyPattern(got string) bool {
	if len(t.patterns) == 0 {
		return true
	}
	for _, pattern := range t.patterns {
		if pattern.MatchString(got) {
			return true
		}
	}
	return false
}

func anyPart(wanted Strings, got string, test func(text, part string) bool) bool {
	if len(wanted) == 0 {
		return true
	}
	for _, part := range wanted {
		if test(got, part) {
			return true
		}
	}
	return false
}
