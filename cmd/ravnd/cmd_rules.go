package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/rules"
)

var rulesDir string

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "List and check detection rules",
	Long: `Detection rules are YAML files. ravnd has built-in rules. To add your
own rules, or to replace a built-in rule, put rule files in a directory and
give it with --rules-dir. A rule in that directory replaces the built-in rule
that has the same id.`,
}

var rulesListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the detection rules that are in effect",
	RunE:  runRulesList,
}

var rulesValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Check that every rule is well formed and has its tests",
	Long: `Check the built-in rules and the rules in --rules-dir. Each rule must have
at least one test that fires and one test that stays silent. The command
prints every problem and fails if there is one.`,
	RunE: runRulesValidate,
}

var rulesTestCmd = &cobra.Command{
	Use:   "test",
	Short: "Run the tests that each rule carries",
	Long: `Run the fires and silent tests of every rule against the real parser and
database code, in a scratch database. Use this before you put a new rule in
--rules-dir.`,
	RunE: runRulesTest,
}

var rulesRunSince string

var rulesRunCmd = &cobra.Command{
	Use:   "run",
	Short: "Check stored events against the rules",
	Long: `Run the detection rules over events that are already in the database.
Use this after you add or change a rule, to find incidents in the history.
An event that a rule has already checked is not counted again, so you can run
the command more than one time.`,
	RunE: runRulesRun,
}

var rulesReloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Make the running server load the rules again, without a restart",
	Long: `Tell the running server to read its rules again. The server reads the
built-in rules and your own rule files, validates them and runs the tests of
every rule. Only when all of that passes does it switch to the new set. When
anything fails, it keeps the rules it had and this command prints what is
wrong.

Your own rule files live in the rules folder next to the database (on an
installed server: /var/lib/ravnd/rules), or in the folder the server was
started with (--rules-dir). 'sudo systemctl reload ravnd' does the same.`,
	Args: cobra.NoArgs,
	RunE: runRulesReload,
}

func init() {
	rulesCmd.PersistentFlags().StringVar(&rulesDir, "rules-dir", "", "directory with your own rule files (default: the rules folder next to the database, when it exists)")
	rulesRunCmd.Flags().StringVar(&rulesRunSince, "since", "24h", "how far back to go, for example 1h, 24h or 7d")
	rulesCmd.AddCommand(rulesListCmd, rulesValidateCmd, rulesTestCmd, rulesRunCmd, rulesReloadCmd)
	rootCmd.AddCommand(rulesCmd)
}

const defaultRulesFolder = "rules"

func ownRulesDir(explicit, dataDir string) string {
	if explicit != "" {
		return explicit
	}
	folder := filepath.Join(dataDir, defaultRulesFolder)
	if info, err := os.Stat(folder); err == nil && info.IsDir() {
		return folder
	}
	return ""
}

func loadRules() ([]detect.Rule, error) {
	return loadRulesFrom(rulesDir, filepath.Dir(dbPath))
}

func rulesLoader() func() ([]detect.Rule, error) {
	explicit, dataDir := rulesDir, filepath.Dir(dbPath)
	return func() ([]detect.Rule, error) { return loadRulesFrom(explicit, dataDir) }
}

func loadRulesFrom(explicit, dataDir string) ([]detect.Rule, error) {
	loaded, err := detect.Load(rules.Builtin, "built-in")
	if err != nil {
		return nil, fmt.Errorf("built-in rules: %w", err)
	}
	for _, r := range loaded {
		if r.Feature == "" {
			return nil, fmt.Errorf("built-in rule %s has no feature", r.ID)
		}
	}
	dir := ownRulesDir(explicit, dataDir)
	if dir == "" {
		return loaded, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("rules directory: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("rules directory %s is not a directory", dir)
	}
	own, err := detect.Load(os.DirFS(dir), dir)
	if err != nil {
		return nil, fmt.Errorf("rules in %s:\n%w", dir, err)
	}
	return detect.Merge(loaded, own), nil
}

func runRulesList(cmd *cobra.Command, _ []string) error {
	loaded, err := loadRules()
	if err != nil {
		return err
	}
	var sel *detect.Selection
	current, selErr := currentSelection(cmd.Context())
	if selErr == nil {
		sel = &current
	}
	if chosenFormat(cmd.OutOrStdout()) != "table" {
		return outputResults(cmd.OutOrStdout(), ruleInfos(loaded, sel), "json")
	}
	tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "ID\tFEATURE\tSTATE\tKIND\tSEVERITY\tORIGIN\tSOURCE\tTITLE"); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	for _, r := range loaded {
		feature := r.Feature
		if feature == "" {
			feature = "custom"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, feature, ruleState(sel, r), r.Kind, r.Severity, ruleOrigin(r), r.Source, r.Title); err != nil {
			return fmt.Errorf("write table: %w", err)
		}
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("write table: %w", err)
	}
	if selErr != nil {
		if _, err := fmt.Fprintf(cmd.ErrOrStderr(), "\nSTATE is ? because the on/off choices could not be read: %v\n", selErr); err != nil {
			return fmt.Errorf("write output: %w", err)
		}
	}
	return nil
}

func runRulesValidate(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	loaded, err := loadRules()
	if err != nil {
		return err
	}
	if len(loaded) == 1 {
		w.Println("1 rule is valid.")
		return nil
	}
	w.Printf("%d rules are valid.\n", len(loaded))
	return nil
}

func runRulesTest(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	loaded, err := loadRules()
	if err != nil {
		return err
	}
	failed := 0
	for _, rule := range loaded {
		if rule.Imported() && len(rule.Tests.Fires)+len(rule.Tests.Silent) == 0 {
			w.Printf("NONE  %s (imported rule, it has no test lines)\n", rule.ID)
			continue
		}
		if testErr := detect.RunTests(cmd.Context(), rule); testErr != nil {
			failed++
			w.Printf("FAIL  %s\n%v\n", rule.ID, testErr)
			continue
		}
		w.Printf("PASS  %s\n", rule.ID)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d rules failed their tests", failed, len(loaded))
	}
	return nil
}

func runRulesRun(cmd *cobra.Command, _ []string) (err error) {
	span, err := parseDuration(rulesRunSince)
	if err != nil {
		return fmt.Errorf("--since: %w", err)
	}
	loaded, err := loadRules()
	if err != nil {
		return err
	}
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := provider.RunMigrations(cmd.Context()); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}

	sel, err := readSelection(cmd.Context(), provider.GetDB())
	if err != nil {
		return err
	}
	loaded = sel.Filter(loaded)
	store := detect.NewAlertStore(provider.GetDB())
	before, err := store.Count(cmd.Context())
	if err != nil {
		return err
	}
	examined, err := detect.Backfill(cmd.Context(), provider.GetDB(), loaded, time.Now().Add(-span))
	if err != nil {
		return err
	}
	after, err := store.Count(cmd.Context())
	if err != nil {
		return err
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("Checked %d events from the last %s against %d rules.\n", examined, rulesRunSince, len(loaded))
	w.Printf("New alerts: %d. Run 'ravnd alerts list -o table' to see them.\n", after-before)
	return nil
}

func runRulesReload(cmd *cobra.Command, _ []string) (err error) {
	report, err := askControl(cmd.Context(), http.MethodPost, controlReloadPath)
	if err != nil {
		return err
	}
	status := report.Status
	if status.Error != "" {
		return fmt.Errorf("the server keeps its %d rules, because the new set has problems:\n%s", status.Rules, status.Error)
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	w.Printf("The running server now uses %d rules.\n", status.Rules)
	return nil
}

func ruleOrigin(r detect.Rule) string {
	if r.Imported() {
		return r.Origin
	}
	return "ravnd"
}

func ruleState(sel *detect.Selection, r detect.Rule) string {
	if sel == nil {
		return "?"
	}
	return onOff(sel.On(r))
}
