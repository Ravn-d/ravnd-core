package sigma

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	opEquals      = "equals"
	opContains    = "contains"
	opContainsAll = "contains_all"
	opStartsWith  = "startswith"
	opEndsWith    = "endswith"
	opRegex       = "regex"
)

var fieldNames = map[string]string{
	"Image":            "parsed.exe",
	"CommandLine":      "command_line",
	"User":             "user",
	"CurrentDirectory": "parsed.cwd",
}

type text struct {
	ops  map[string][]string
	fold bool
}

type block struct {
	classUID int
	fields   map[string]*text
}

type entry struct {
	field  string
	op     string
	values []string
	fold   bool
}

type selection struct {
	blocks       []block
	alternatives bool
}

func (b block) MarshalYAML() (any, error) {
	out := map[string]any{}
	if b.classUID != 0 {
		out["class_uid"] = b.classUID
	}
	parsed := map[string]any{}
	for name, value := range b.fields {
		if key, isParsed := strings.CutPrefix(name, "parsed."); isParsed {
			parsed[key] = value.yaml()
			continue
		}
		out[name] = value.yaml()
	}
	if len(parsed) > 0 {
		out["parsed"] = parsed
	}
	return out, nil
}

func (t *text) yaml() map[string]any {
	out := map[string]any{}
	for op, values := range t.ops {
		out[op] = values
	}
	if t.fold {
		out["ignore_case"] = true
	}
	return out
}

func (b *block) add(e entry) bool {
	if b.fields == nil {
		b.fields = map[string]*text{}
	}
	field, found := b.fields[e.field]
	if !found {
		b.fields[e.field] = &text{ops: map[string][]string{e.op: e.values}, fold: e.fold}
		return true
	}
	if _, used := field.ops[e.op]; used || field.fold != e.fold {
		return false
	}
	field.ops[e.op] = e.values
	return true
}

func pack(entries []entry) []block {
	var blocks []block
	for _, e := range entries {
		placed := false
		for i := range blocks {
			if blocks[i].add(e) {
				placed = true
				break
			}
		}
		if !placed {
			fresh := block{}
			fresh.add(e)
			blocks = append(blocks, fresh)
		}
	}
	return blocks
}

func readSelection(node yaml.Node) (selection, error) {
	switch node.Kind {
	case yaml.MappingNode:
		entries, err := readEntries(node)
		if err != nil {
			return selection{}, err
		}
		return selection{blocks: pack(entries)}, nil
	case yaml.SequenceNode:
		return readAlternatives(node)
	default:
		return selection{}, fmt.Errorf("%w: this form of selection", ErrUnsupported)
	}
}

func readAlternatives(node yaml.Node) (selection, error) {
	found := selection{alternatives: true}
	for _, item := range node.Content {
		if item.Kind != yaml.MappingNode {
			return selection{}, fmt.Errorf("%w: a search for words in the whole event", ErrUnsupported)
		}
		entries, err := readEntries(*item)
		if err != nil {
			return selection{}, err
		}
		blocks := pack(entries)
		if len(blocks) != 1 {
			return selection{}, fmt.Errorf("%w: an alternative that needs two conditions on one field", ErrUnsupported)
		}
		found.blocks = append(found.blocks, blocks[0])
	}
	return found, nil
}

func readEntries(node yaml.Node) ([]entry, error) {
	var entries []entry
	for i := 0; i+1 < len(node.Content); i += 2 {
		values, err := readValues(node.Content[i+1])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", node.Content[i].Value, err)
		}
		found, err := readEntry(node.Content[i].Value, values)
		if err != nil {
			return nil, err
		}
		entries = append(entries, found)
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: a selection with a field", ErrUnsupported)
	}
	return entries, nil
}

func readValues(node *yaml.Node) ([]string, error) {
	items := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		items = node.Content
	}
	values := make([]string, 0, len(items))
	for _, item := range items {
		if item.Kind != yaml.ScalarNode || item.Tag == "!!null" || item.Value == "" {
			return nil, fmt.Errorf("%w: an empty value or a nested value", ErrUnsupported)
		}
		values = append(values, item.Value)
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: a field with a value", ErrUnsupported)
	}
	return values, nil
}

func readEntry(key string, values []string) (entry, error) {
	parts := strings.Split(key, "|")
	field, known := fieldNames[parts[0]]
	if !known {
		return entry{}, fmt.Errorf("%w: the field %s", ErrUnsupported, parts[0])
	}
	op, err := operator(parts[1:])
	if err != nil {
		return entry{}, fmt.Errorf("%s: %w", key, err)
	}
	found := entry{field: field, op: op, values: values, fold: op != opRegex}
	if op == opRegex || !slices.ContainsFunc(values, hasWildcard) {
		return found, nil
	}
	if op == opContainsAll {
		return entry{}, fmt.Errorf("%w: wildcards in a list where every text must match", ErrUnsupported)
	}
	patterns := make([]string, 0, len(values))
	for _, value := range values {
		patterns = append(patterns, wildcardPattern(op, value))
	}
	return entry{field: field, op: opRegex, values: patterns}, nil
}

func operator(modifiers []string) (string, error) {
	switch strings.Join(modifiers, "|") {
	case "":
		return opEquals, nil
	case "contains":
		return opContains, nil
	case "contains|all":
		return opContainsAll, nil
	case "startswith":
		return opStartsWith, nil
	case "endswith":
		return opEndsWith, nil
	case "re":
		return opRegex, nil
	}
	return "", fmt.Errorf("%w: the modifier %s", ErrUnsupported, strings.Join(modifiers, "|"))
}

func hasWildcard(value string) bool {
	escaped := false
	for _, r := range value {
		switch {
		case escaped:
			escaped = false
		case r == '\\':
			escaped = true
		case r == '*' || r == '?':
			return true
		}
	}
	return false
}

func wildcardPattern(op, value string) string {
	var pattern strings.Builder
	pattern.WriteString("(?i)")
	if op == opEquals || op == opStartsWith {
		pattern.WriteString("^")
	}
	escaped := false
	for _, r := range value {
		switch {
		case escaped:
			pattern.WriteString(regexp.QuoteMeta(string(r)))
			escaped = false
		case r == '\\':
			escaped = true
		case r == '*':
			pattern.WriteString(".*")
		case r == '?':
			pattern.WriteString(".")
		default:
			pattern.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	if op == opEquals || op == opEndsWith {
		pattern.WriteString("$")
	}
	return pattern.String()
}
