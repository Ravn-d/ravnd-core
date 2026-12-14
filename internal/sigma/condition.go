package sigma

import (
	"fmt"
	"sort"
	"strings"
)

type term struct {
	negative bool
	every    bool
	names    []string
}

func applyCondition(out *output, selections map[string]selection, condition string) error {
	if condition == "" {
		return fmt.Errorf("%w: one condition in text form", ErrUnsupported)
	}
	if strings.ContainsAny(condition, "()|") || strings.Contains(" "+condition+" ", " or ") {
		return fmt.Errorf("%w: the condition %q", ErrUnsupported, condition)
	}
	for _, part := range strings.Split(condition, " and ") {
		found, err := readTerm(part, selections)
		if err != nil {
			return err
		}
		if err := found.apply(out, selections); err != nil {
			return fmt.Errorf("condition %q: %w", condition, err)
		}
	}
	if len(out.AllOf)+len(out.AnyOf) == 0 {
		return fmt.Errorf("%w: a condition that selects something", ErrUnsupported)
	}
	return nil
}

func readTerm(part string, selections map[string]selection) (term, error) {
	var found term
	part = strings.TrimSpace(part)
	if rest, negative := strings.CutPrefix(part, "not "); negative {
		found.negative, part = true, strings.TrimSpace(rest)
	}
	pattern := part
	found.every = true
	if rest, all := strings.CutPrefix(part, "all of "); all {
		pattern = rest
	} else if rest, one := cutOneOf(part); one {
		pattern, found.every = rest, false
	}
	found.names = matchNames(pattern, selections)
	if len(found.names) == 0 {
		return term{}, fmt.Errorf("%w: the condition part %q", ErrUnsupported, part)
	}
	return found, nil
}

func cutOneOf(part string) (string, bool) {
	for _, prefix := range []string{"1 of ", "any of "} {
		if rest, found := strings.CutPrefix(part, prefix); found {
			return rest, true
		}
	}
	return "", false
}

func matchNames(pattern string, selections map[string]selection) []string {
	var names []string
	prefix, wild := strings.CutSuffix(pattern, "*")
	for name := range selections {
		switch {
		case pattern == "them" && !strings.HasPrefix(name, "_"):
			names = append(names, name)
		case wild && strings.HasPrefix(name, prefix):
			names = append(names, name)
		case name == pattern:
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func (t term) apply(out *output, selections map[string]selection) error {
	if t.negative {
		return t.applyNegative(out, selections)
	}
	var alternatives []block
	for _, name := range t.names {
		found := selections[name]
		switch {
		case found.alternatives:
			if t.every && len(alternatives) > 0 {
				return fmt.Errorf("%w: two groups of alternatives", ErrUnsupported)
			}
			alternatives = append(alternatives, found.blocks...)
		case t.every || len(t.names) == 1:
			out.AllOf = append(out.AllOf, found.blocks...)
		case len(found.blocks) == 1:
			alternatives = append(alternatives, found.blocks[0])
		default:
			return fmt.Errorf("%w: an alternative that needs two conditions on one field", ErrUnsupported)
		}
	}
	if len(alternatives) == 0 {
		return nil
	}
	if len(out.AnyOf) > 0 {
		return fmt.Errorf("%w: two groups of alternatives", ErrUnsupported)
	}
	out.AnyOf = alternatives
	return nil
}

func (t term) applyNegative(out *output, selections map[string]selection) error {
	if t.every && len(t.names) > 1 {
		return fmt.Errorf("%w: 'not all of'", ErrUnsupported)
	}
	for _, name := range t.names {
		found := selections[name]
		if !found.alternatives && len(found.blocks) != 1 {
			return fmt.Errorf("%w: a filter that needs two conditions on one field", ErrUnsupported)
		}
		out.NoneOf = append(out.NoneOf, found.blocks...)
	}
	return nil
}
