package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/settings"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

const (
	settingFeaturesOff = "features.off"
	settingRulesOff    = "rules.off"
)

var featureNeeds = map[string]string{
	"auth":     "the login log (auth.log or the journal)",
	"programs": "program runs from auditd: install.sh agent --programs",
	"files":    "key-file watches: install.sh agent --files",
}

var featuresCmd = &cobra.Command{
	Use:   "features",
	Short: "Turn groups of detection rules on or off",
	Long: `The built-in rules are grouped by the data they need: auth (the login log),
programs (auditd program runs) and files (key-file watches). Every feature is on
by default. A feature that is off makes no alerts. Turning a feature off does not
change what the agents collect.`,
}

var featuresListCmd = &cobra.Command{
	Use:   "list",
	Short: "Show each feature, whether it is on, and what it needs",
	Args:  cobra.NoArgs,
	RunE:  runFeaturesList,
}

var featuresEnableCmd = &cobra.Command{
	Use:   "enable FEATURE",
	Short: "Turn a feature on",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setFeature(cmd, args[0], true) },
}

var featuresDisableCmd = &cobra.Command{
	Use:   "disable FEATURE",
	Short: "Turn a feature off",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setFeature(cmd, args[0], false) },
}

var featuresExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Print the feature, rule and server part choices as YAML, for git or a configuration tool",
	Args:  cobra.NoArgs,
	RunE:  runFeaturesExport,
}

var featuresImportCmd = &cobra.Command{
	Use:   "import FILE",
	Short: "Replace the feature, rule and server part choices with the ones in a YAML file",
	Args:  cobra.ExactArgs(1),
	RunE:  runFeaturesImport,
}

var rulesEnableCmd = &cobra.Command{
	Use:   "enable RULE-ID",
	Short: "Turn a rule on again",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setRule(cmd, args[0], true) },
}

var rulesDisableCmd = &cobra.Command{
	Use:   "disable RULE-ID",
	Short: "Turn one rule off; its feature stays on",
	Args:  cobra.ExactArgs(1),
	RunE:  func(cmd *cobra.Command, args []string) error { return setRule(cmd, args[0], false) },
}

func init() {
	featuresCmd.AddCommand(featuresListCmd, featuresEnableCmd, featuresDisableCmd, featuresExportCmd, featuresImportCmd)
	rulesCmd.AddCommand(rulesEnableCmd, rulesDisableCmd)
	rootCmd.AddCommand(featuresCmd)
}

func readSelection(ctx context.Context, db *sql.DB) (detect.Selection, error) {
	store := settings.NewStore(db)
	var sel detect.Selection
	for key, target := range map[string]*[]string{settingFeaturesOff: &sel.FeaturesOff, settingRulesOff: &sel.RulesOff} {
		value, found, err := store.Get(ctx, key)
		if err != nil {
			return detect.Selection{}, err
		}
		if !found {
			continue
		}
		if err := json.Unmarshal([]byte(value), target); err != nil {
			return detect.Selection{}, fmt.Errorf("read setting %s: %w", key, err)
		}
	}
	return sel, nil
}

func writeSelection(ctx context.Context, db *sql.DB, sel detect.Selection) error {
	store := settings.NewStore(db)
	for key, list := range map[string][]string{settingFeaturesOff: sel.FeaturesOff, settingRulesOff: sel.RulesOff} {
		sorted := append([]string{}, list...)
		slices.Sort(sorted)
		value, err := json.Marshal(slices.Compact(sorted))
		if err != nil {
			return fmt.Errorf("encode setting %s: %w", key, err)
		}
		if err := store.Set(ctx, key, string(value)); err != nil {
			return err
		}
	}
	return nil
}

type choices struct {
	sel      detect.Selection
	partsOff []string
}

func readChoices(ctx context.Context, db *sql.DB) (choices, error) {
	sel, err := readSelection(ctx, db)
	if err != nil {
		return choices{}, err
	}
	partsOff, err := readPartsOff(ctx, db)
	return choices{sel: sel, partsOff: partsOff}, err
}

func currentSelection(ctx context.Context) (detect.Selection, error) {
	c, err := currentChoices(ctx)
	return c.sel, err
}

func currentChoices(ctx context.Context) (c choices, err error) {
	if _, statErr := os.Stat(dbPath); errors.Is(statErr, os.ErrNotExist) {
		return choices{}, nil
	}
	provider, err := openProvider(ctx, true)
	if err != nil {
		return choices{}, err
	}
	defer closer.Join(&err, provider, "database")
	return readChoices(ctx, provider.GetDB())
}

func changeChoices(cmd *cobra.Command, change func(*choices) error) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := provider.RunMigrations(cmd.Context()); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}
	c, err := readChoices(cmd.Context(), provider.GetDB())
	if err != nil {
		return err
	}
	if err := change(&c); err != nil {
		return err
	}
	if err := writeSelection(cmd.Context(), provider.GetDB(), c.sel); err != nil {
		return err
	}
	if err := writePartsOff(cmd.Context(), provider.GetDB(), c.partsOff); err != nil {
		return err
	}
	return tellServer(cmd, c)
}

func tellServer(cmd *cobra.Command, c choices) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	report, err := askControl(cmd.Context(), http.MethodPost, controlReloadPath)
	if errors.Is(err, errNoServer) {
		w.Println("Saved. No running server was found; the change applies when the server starts.")
		return nil
	}
	if err != nil {
		return err
	}
	if report.Status.Error != "" {
		return fmt.Errorf("saved, but the running server keeps its %d rules, because the rule set has problems:\n%s", report.Status.Rules, report.Status.Error)
	}
	w.Printf("Saved. The running server now uses %d rules, and its receiver is %s.\n", report.Status.Rules, onOff(!slices.Contains(c.partsOff, partReceiver)))
	return nil
}

func knownFeature(name string) error {
	if slices.Contains(detect.Features, name) {
		return nil
	}
	return fmt.Errorf("no feature named %q; the features are %v", name, detect.Features)
}

func setFeature(cmd *cobra.Command, name string, on bool) error {
	if err := knownFeature(name); err != nil {
		return err
	}
	return changeChoices(cmd, func(c *choices) error {
		c.sel.FeaturesOff = toggle(c.sel.FeaturesOff, name, on)
		return nil
	})
}

func setRule(cmd *cobra.Command, id string, on bool) error {
	loaded, err := loadRules()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(loaded, func(r detect.Rule) bool { return r.ID == id })
	if i < 0 {
		return fmt.Errorf("no rule with the id %q; see: ravnd rules list", id)
	}
	return changeChoices(cmd, func(c *choices) error {
		c.sel.RulesOff = toggle(c.sel.RulesOff, id, on)
		if on && slices.Contains(c.sel.FeaturesOff, loaded[i].Feature) {
			return fmt.Errorf("the rule %s belongs to the feature %s, which is off; run: ravnd features enable %s", id, loaded[i].Feature, loaded[i].Feature)
		}
		return nil
	})
}

func toggle(list []string, item string, on bool) []string {
	list = slices.DeleteFunc(list, func(s string) bool { return s == item })
	if !on {
		list = append(list, item)
	}
	return list
}

func runFeaturesList(cmd *cobra.Command, _ []string) error {
	loaded, err := loadRules()
	if err != nil {
		return err
	}
	sel, err := currentSelection(cmd.Context())
	if err != nil {
		return err
	}
	type row struct {
		Feature string `json:"feature"`
		On      bool   `json:"on"`
		Rules   int    `json:"rules"`
		Needs   string `json:"needs"`
	}
	rows := make([]row, 0, len(detect.Features))
	for _, name := range detect.Features {
		count := 0
		for _, r := range loaded {
			if r.Feature == name {
				count++
			}
		}
		rows = append(rows, row{name, !slices.Contains(sel.FeaturesOff, name), count, featureNeeds[name]})
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(), rows, "json")
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	lines := "FEATURE\tSTATE\tRULES\tNEEDS\n"
	for _, r := range rows {
		lines += fmt.Sprintf("%s\t%s\t%d\t%s\n", r.Feature, onOff(r.On), r.Rules, r.Needs)
	}
	if _, err := io.WriteString(tw, lines); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	b.WriteString("\nA feature that is off makes no alerts. The agents still collect its data;\nchange collection with install.sh.\n")
	if _, err := io.WriteString(cmd.OutOrStdout(), b.String()); err != nil {
		return fmt.Errorf("write output: %w", err)
	}
	return nil
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

type selectionFile struct {
	Features map[string]string `yaml:"features"`
	Rules    map[string]string `yaml:"rules,omitempty"`
	Parts    map[string]string `yaml:"parts,omitempty"`
}

func runFeaturesExport(cmd *cobra.Command, _ []string) error {
	c, err := currentChoices(cmd.Context())
	if err != nil {
		return err
	}
	sel := c.sel
	file := selectionFile{Features: map[string]string{}, Rules: map[string]string{}, Parts: map[string]string{}}
	for _, name := range serverParts {
		file.Parts[name] = onOff(!slices.Contains(c.partsOff, name))
	}
	for _, name := range detect.Features {
		file.Features[name] = onOff(!slices.Contains(sel.FeaturesOff, name))
	}
	for _, id := range sel.RulesOff {
		file.Rules[id] = "off"
	}
	enc := yaml.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent(2)
	if err := enc.Encode(file); err != nil {
		return fmt.Errorf("write YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("write YAML: %w", err)
	}
	return nil
}

func runFeaturesImport(cmd *cobra.Command, args []string) error {
	data, err := os.ReadFile(args[0])
	if err != nil {
		return fmt.Errorf("read %s: %w", args[0], err)
	}
	var file selectionFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return fmt.Errorf("read %s: %w", args[0], err)
	}
	loaded, err := loadRules()
	if err != nil {
		return err
	}
	sel, err := selectionFromFile(file, loaded)
	partsOff, partProblems := offList(file.Parts, "part", knownPart)
	if err := errors.Join(append([]error{err}, partProblems...)...); err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	return changeChoices(cmd, func(current *choices) error {
		*current = choices{sel: sel, partsOff: partsOff}
		return nil
	})
}

func selectionFromFile(file selectionFile, loaded []detect.Rule) (detect.Selection, error) {
	isRule := func(id string) error {
		if slices.ContainsFunc(loaded, func(r detect.Rule) bool { return r.ID == id }) {
			return nil
		}
		return fmt.Errorf("no rule with the id %q", id)
	}
	featuresOff, featureProblems := offList(file.Features, "feature", knownFeature)
	rulesOff, ruleProblems := offList(file.Rules, "rule", isRule)
	sel := detect.Selection{FeaturesOff: featuresOff, RulesOff: rulesOff}
	return sel, errors.Join(append(featureProblems, ruleProblems...)...)
}

func offList(states map[string]string, kind string, known func(string) error) ([]string, []error) {
	var off []string
	var problems []error
	for name, state := range states {
		if err := known(name); err != nil {
			problems = append(problems, err)
		}
		switch state {
		case "off":
			off = append(off, name)
		case "on":
		default:
			problems = append(problems, fmt.Errorf("%s %s: %q must be on or off", kind, name, state))
		}
	}
	return off, problems
}
