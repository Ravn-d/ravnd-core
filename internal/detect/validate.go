package detect

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var idPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var groupFields = []string{"agent_id", "host", "process", "source_ip", "user"}

func (r Rule) Validate() error {
	var problems []error
	add := func(format string, args ...any) {
		problems = append(problems, fmt.Errorf(format, args...))
	}

	if !idPattern.MatchString(r.ID) {
		add("id %q must be lower-case words joined by hyphens, such as ssh-brute-force", r.ID)
	}
	if r.Version < 1 {
		add("version must be 1 or more")
	}
	if strings.TrimSpace(r.Title) == "" {
		add("title is empty")
	}
	if _, err := r.SeverityID(); err != nil {
		add("severity %q must be one of %s", r.Severity, strings.Join(severityNames(), ", "))
	}
	if r.Origin != "" && r.Origin != OriginSigma {
		add("origin %q must be empty or %q", r.Origin, OriginSigma)
	}
	if r.Feature != "" && !slices.Contains(Features, r.Feature) {
		add("feature %q must be empty or one of %s", r.Feature, strings.Join(Features, ", "))
	}
	if r.Match.IsEmpty() && len(r.AllOf)+len(r.AnyOf) == 0 {
		add("match is empty, so the rule would fire on every event")
	}
	problems = append(problems, r.validateBlocks()...)
	for _, field := range r.GroupBy {
		if !slices.Contains(groupFields, field) {
			add("group_by field %q must be one of %s", field, strings.Join(groupFields, ", "))
		}
	}
	problems = append(problems, r.validateKind()...)
	problems = append(problems, r.Tests.validate(r.Imported())...)
	problems = append(problems, r.validateKnownLines()...)

	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("rule %q: %w", r.ID, errors.Join(problems...))
}

func (r Rule) validateKind() []error {
	switch r.Kind {
	case KindMatch:
		return r.validateMatchKind()
	case KindThreshold:
		if r.FirstSeen != nil {
			return []error{errors.New("a threshold rule cannot have first_seen; set kind to first_seen")}
		}
		return r.validateThreshold()
	case KindFirstSeen:
		return r.validateFirstSeen()
	default:
		return []error{fmt.Errorf("kind %q must be match, threshold or first_seen", r.Kind)}
	}
}

func (r Rule) validateMatchKind() []error {
	if r.Threshold != nil {
		return []error{errors.New("a match rule cannot have a threshold; set kind to threshold")}
	}
	if r.FirstSeen != nil {
		return []error{errors.New("a match rule cannot have first_seen; set kind to first_seen")}
	}
	return nil
}

func (r Rule) validateFirstSeen() []error {
	var problems []error
	if r.Threshold != nil {
		problems = append(problems, errors.New("a first_seen rule cannot have a threshold"))
	}
	if r.FirstSeen == nil {
		return append(problems, errors.New("a first_seen rule needs first_seen with field and learn"))
	}
	field := r.FirstSeen.Field
	if !slices.Contains(groupFields, field) && !isParsedField(field) {
		problems = append(problems, fmt.Errorf("first_seen.field %q must be one of %s, or parsed.<name>", field, strings.Join(groupFields, ", ")))
	}
	if slices.Contains(r.GroupBy, field) {
		problems = append(problems, fmt.Errorf("first_seen.field %q is also in group_by, so no value could ever be new", field))
	}
	if r.FirstSeen.Learn.Std() < 0 {
		problems = append(problems, errors.New("first_seen.learn must be zero or a positive duration such as 7d"))
	}
	if len(r.GroupBy) == 0 {
		problems = append(problems, errors.New("a first_seen rule needs group_by, so that ravnd knows for whom a value is new"))
	}
	return problems
}

func isParsedField(field string) bool {
	name, parsed := strings.CutPrefix(field, "parsed.")
	return parsed && name != ""
}

func (r Rule) validateThreshold() []error {
	var problems []error
	if r.Threshold == nil {
		return []error{errors.New("a threshold rule needs a threshold with count and within")}
	}
	if r.Threshold.Count < 2 {
		problems = append(problems, errors.New("threshold.count must be 2 or more; use kind match for a single event"))
	}
	if r.Threshold.Within.Std() <= 0 {
		problems = append(problems, errors.New("threshold.within must be a positive duration such as 5m"))
	}
	if len(r.GroupBy) == 0 {
		problems = append(problems, errors.New("a threshold rule needs group_by, so that events are counted per source and not across everyone"))
	}
	if d := r.Threshold.Distinct; d != "" && !slices.Contains(groupFields, d) {
		problems = append(problems, fmt.Errorf("threshold.distinct %q must be one of %s", d, strings.Join(groupFields, ", ")))
	}
	if d := r.Threshold.Distinct; d != "" && slices.Contains(r.GroupBy, d) {
		problems = append(problems, fmt.Errorf("threshold.distinct %q is also in group_by, so it could never count more than one value", d))
	}
	return problems
}

func (t Tests) validate(imported bool) []error {
	var problems []error
	if len(t.Fires) == 0 && !imported {
		problems = append(problems, errors.New("tests.fires is empty; a rule must prove that it detects something"))
	}
	if len(t.Silent) == 0 && !imported {
		problems = append(problems, errors.New("tests.silent is empty; a rule must prove that it stays quiet on normal activity"))
	}
	for kind, cases := range map[string][]TestCase{"fires": t.Fires, "silent": t.Silent} {
		for i, c := range cases {
			if len(c.Lines) == 0 {
				problems = append(problems, fmt.Errorf("tests.%s[%d] has no lines", kind, i))
			}
		}
	}
	sort.Slice(problems, func(i, j int) bool { return problems[i].Error() < problems[j].Error() })
	return problems
}

func severityNames() []string {
	names := make([]string, 0, len(severityIDs))
	for name := range severityIDs {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return severityIDs[names[i]] < severityIDs[names[j]] })
	return names
}

func (r Rule) validateBlocks() []error {
	var problems []error
	lists := []struct {
		name   string
		blocks []Match
	}{{"all_of", r.AllOf}, {"any_of", r.AnyOf}, {"none_of", r.NoneOf}}
	for _, list := range lists {
		for i, block := range list.blocks {
			if block.IsEmpty() {
				problems = append(problems, fmt.Errorf("%s[%d] is empty, so it would match every event", list.name, i))
			}
		}
	}
	return problems
}

func (r Rule) validateKnownLines() []error {
	if r.Kind == KindFirstSeen {
		return nil
	}
	for _, c := range append(append([]TestCase{}, r.Tests.Fires...), r.Tests.Silent...) {
		if len(c.Known) > 0 {
			return []error{errors.New("only a first_seen rule can have known lines in a test")}
		}
	}
	return nil
}
