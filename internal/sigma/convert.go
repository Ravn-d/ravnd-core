package sigma

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Ravn-d/ravnd-core/internal/detect"
)

var (
	ErrNotProgramRun = errors.New("it is not a rule about program runs on Linux")
	ErrRetired       = errors.New("its status is deprecated or unsupported")
	ErrUnsupported   = errors.New("it needs something that ravnd does not have")
)

type document struct {
	Title          string               `yaml:"title"`
	ID             string               `yaml:"id"`
	Status         string               `yaml:"status"`
	Description    string               `yaml:"description"`
	Author         string               `yaml:"author"`
	Level          string               `yaml:"level"`
	FalsePositives []string             `yaml:"falsepositives"`
	LogSource      logSource            `yaml:"logsource"`
	Detection      map[string]yaml.Node `yaml:"detection"`
}

type logSource struct {
	Product  string `yaml:"product"`
	Category string `yaml:"category"`
}

type Converted struct {
	ID   string
	YAML []byte
	Rule detect.Rule
}

type output struct {
	ID          string  `yaml:"id"`
	Version     int     `yaml:"version"`
	Title       string  `yaml:"title"`
	Description string  `yaml:"description"`
	Origin      string  `yaml:"origin"`
	Author      string  `yaml:"author,omitempty"`
	Reference   string  `yaml:"reference,omitempty"`
	Severity    string  `yaml:"severity"`
	Kind        string  `yaml:"kind"`
	Match       block   `yaml:"match"`
	AllOf       []block `yaml:"all_of,omitempty"`
	AnyOf       []block `yaml:"any_of,omitempty"`
	NoneOf      []block `yaml:"none_of,omitempty"`
}

var severities = map[string]string{
	"informational": "info",
	"low":           "low",
	"medium":        "medium",
	"high":          "high",
	"critical":      "critical",
}

var slugBreak = regexp.MustCompile(`[^a-z0-9]+`)

func Convert(data []byte) (Converted, error) {
	var doc document
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return Converted{}, fmt.Errorf("read the Sigma rule: %w", err)
	}
	if doc.LogSource.Product != "linux" || doc.LogSource.Category != "process_creation" {
		return Converted{}, ErrNotProgramRun
	}
	if doc.Status == "deprecated" || doc.Status == "unsupported" {
		return Converted{}, ErrRetired
	}
	out, err := doc.convert()
	if err != nil {
		return Converted{}, err
	}
	text, err := yaml.Marshal(out)
	if err != nil {
		return Converted{}, fmt.Errorf("write the rule: %w", err)
	}
	rule, err := detect.ParseRule(text)
	if err != nil {
		return Converted{}, fmt.Errorf("the converted rule is not valid: %w", err)
	}
	return Converted{ID: out.ID, YAML: text, Rule: rule}, nil
}

func (d document) convert() (output, error) {
	severity, known := severities[d.Level]
	if !known {
		severity = "medium"
	}
	out := output{
		ID:          ruleID(d.Title),
		Version:     1,
		Title:       strings.TrimSpace(d.Title),
		Description: d.description(),
		Origin:      detect.OriginSigma,
		Author:      strings.TrimSpace(d.Author),
		Reference:   "Sigma rule " + d.ID,
		Severity:    severity,
		Kind:        string(detect.KindMatch),
		Match:       block{classUID: 1007},
	}
	if out.ID == "sigma-" || out.Title == "" {
		return output{}, fmt.Errorf("%w: a title", ErrUnsupported)
	}
	selections, err := d.selections()
	if err != nil {
		return output{}, err
	}
	if err := applyCondition(&out, selections, d.condition()); err != nil {
		return output{}, err
	}
	return out, nil
}

func (d document) description() string {
	text := strings.TrimSpace(d.Description)
	if len(d.FalsePositives) > 0 {
		text += "\nFalse positives: " + strings.Join(d.FalsePositives, "; ")
	}
	return text
}

func (d document) condition() string {
	node, found := d.Detection["condition"]
	if !found || node.Kind != yaml.ScalarNode {
		return ""
	}
	return strings.Join(strings.Fields(strings.ToLower(node.Value)), " ")
}

func (d document) selections() (map[string]selection, error) {
	selections := map[string]selection{}
	for name, node := range d.Detection {
		if name == "condition" || name == "timeframe" {
			continue
		}
		found, err := readSelection(node)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		selections[strings.ToLower(name)] = found
	}
	return selections, nil
}

func ruleID(title string) string {
	return "sigma-" + strings.Trim(slugBreak.ReplaceAllString(strings.ToLower(title), "-"), "-")
}
