package detect

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/Ravn-d/ravnd-core/internal/logparse"
)

type Kind string

const (
	KindMatch     Kind = "match"
	KindThreshold Kind = "threshold"
	KindFirstSeen Kind = "first_seen"
)

type Rule struct {
	ID          string     `yaml:"id"`
	Version     int        `yaml:"version"`
	Title       string     `yaml:"title"`
	Description string     `yaml:"description"`
	Origin      string     `yaml:"origin"`
	Author      string     `yaml:"author"`
	Reference   string     `yaml:"reference"`
	Severity    string     `yaml:"severity"`
	Feature     string     `yaml:"feature"`
	Kind        Kind       `yaml:"kind"`
	Match       Match      `yaml:"match"`
	Not         Match      `yaml:"not"`
	AllOf       []Match    `yaml:"all_of"`
	AnyOf       []Match    `yaml:"any_of"`
	NoneOf      []Match    `yaml:"none_of"`
	GroupBy     []string   `yaml:"group_by"`
	Threshold   *Threshold `yaml:"threshold"`
	FirstSeen   *FirstSeen `yaml:"first_seen"`
	Tests       Tests      `yaml:"tests"`
	Source      string     `yaml:"-"`
	File        string     `yaml:"-"`
}

type Match struct {
	ClassUID        Ints            `yaml:"class_uid"`
	StatusID        Ints            `yaml:"status_id"`
	Process         Text            `yaml:"process"`
	User            Text            `yaml:"user"`
	Host            Text            `yaml:"host"`
	SourceIP        Text            `yaml:"source_ip"`
	CommandLine     Text            `yaml:"command_line"`
	MessageContains Strings         `yaml:"message_contains"`
	Parsed          map[string]Text `yaml:"parsed"`
}

func (m Match) IsEmpty() bool {
	texts := []Text{m.Process, m.User, m.Host, m.SourceIP, m.CommandLine}
	for _, text := range texts {
		if !text.IsEmpty() {
			return false
		}
	}
	return len(m.ClassUID)+len(m.StatusID)+len(m.MessageContains)+len(m.Parsed) == 0
}

type Threshold struct {
	Count    int      `yaml:"count"`
	Within   Duration `yaml:"within"`
	Distinct string   `yaml:"distinct"`
}

type Tests struct {
	Fires  []TestCase `yaml:"fires"`
	Silent []TestCase `yaml:"silent"`
}

type TestCase struct {
	Name      string   `yaml:"name"`
	Collector string   `yaml:"collector"`
	Known     []string `yaml:"known"`
	Lines     []string `yaml:"lines"`
}

type Ints []int

func (v *Ints) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.SequenceNode {
		var many []int
		if err := node.Decode(&many); err != nil {
			return fmt.Errorf("line %d: want a list of numbers: %w", node.Line, err)
		}
		*v = many
		return nil
	}
	var one int
	if err := node.Decode(&one); err != nil {
		return fmt.Errorf("line %d: want a number or a list of numbers: %w", node.Line, err)
	}
	*v = Ints{one}
	return nil
}

type Strings []string

func (v *Strings) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.SequenceNode {
		var many []string
		if err := node.Decode(&many); err != nil {
			return fmt.Errorf("line %d: want a list of texts: %w", node.Line, err)
		}
		*v = many
		return nil
	}
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: want a text or a list of texts", node.Line)
	}
	*v = Strings{node.Value}
	return nil
}

type Duration time.Duration

func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: want a duration such as 5m or 1h", node.Line)
	}
	parsed, err := parseSpan(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %q is not a duration such as 5m, 1h or 7d: %w", node.Line, node.Value, err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

var ErrUnknownSeverity = errors.New("unknown severity")

var severityIDs = map[string]int{
	"info":     logparse.SeverityInformational,
	"low":      logparse.SeverityLow,
	"medium":   logparse.SeverityMedium,
	"high":     logparse.SeverityHigh,
	"critical": logparse.SeverityCritical,
}

func SeverityRank(name string) (int, error) {
	id, ok := severityIDs[name]
	if !ok {
		return 0, fmt.Errorf("%w %q", ErrUnknownSeverity, name)
	}
	return id, nil
}

func (r Rule) SeverityID() (int, error) {
	return SeverityRank(r.Severity)
}

const OriginSigma = "sigma"

func (r Rule) Imported() bool {
	return r.Origin != ""
}

type FirstSeen struct {
	Field string   `yaml:"field"`
	Learn Duration `yaml:"learn"`
}

func parseSpan(text string) (time.Duration, error) {
	days, isDays := strings.CutSuffix(text, "d")
	if !isDays {
		span, err := time.ParseDuration(text)
		if err != nil {
			return 0, fmt.Errorf("read duration: %w", err)
		}
		return span, nil
	}
	count, err := strconv.Atoi(days)
	if err != nil || count < 0 {
		return 0, fmt.Errorf("%q is not a number of days", days)
	}
	return time.Duration(count) * 24 * time.Hour, nil
}
