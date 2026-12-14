package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/detect"
	"github.com/Ravn-d/ravnd-core/internal/sigma"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

var (
	sigmaSince      string
	sigmaMaxMatches int
	sigmaDetails    bool
	sigmaDryRun     bool
)

var rulesImportSigmaCmd = &cobra.Command{
	Use:   "import-sigma <file-or-folder>...",
	Short: "Convert Sigma rules about program runs and put them in your rules folder",
	Long: `Read Sigma rule files (https://github.com/SigmaHQ/sigma), convert the rules
about program runs on Linux to ravnd rules, and write them to your rules
folder. ravnd does not contain Sigma rules: download them yourself, for
example the folder rules/linux/process_creation.

An imported rule has "origin: sigma" and keeps the name of its author. It has
no test lines, so ravnd checks it in another way: it counts how many events
that the server already has would match. A rule that matches more events than
--max-matches is not imported, because it would fire on normal activity.

A rule that ravnd cannot convert is left out, and the command says why.`,
	Args: cobra.MinimumNArgs(1),
	RunE: runRulesImportSigma,
}

func init() {
	rulesImportSigmaCmd.Flags().StringVar(&sigmaSince, "since", "7d", "how far back to check the stored events, for example 24h or 30d")
	rulesImportSigmaCmd.Flags().IntVar(&sigmaMaxMatches, "max-matches", 10, "leave out a rule that matches more stored events than this")
	rulesImportSigmaCmd.Flags().BoolVar(&sigmaDetails, "details", false, "list every rule that was left out, and every rule that matches stored events")
	rulesImportSigmaCmd.Flags().BoolVar(&sigmaDryRun, "dry-run", false, "convert and check, but write no files")
	rulesCmd.AddCommand(rulesImportSigmaCmd)
}

type sigmaImport struct {
	read      int
	converted []sigma.Converted
	leftOut   map[string][]string
	matches   map[string]int
	examined  int
	checked   bool
	refused   []sigma.Converted
	accepted  []sigma.Converted
	target    string
}

func runRulesImportSigma(cmd *cobra.Command, args []string) (err error) {
	span, err := parseDuration(sigmaSince)
	if err != nil {
		return fmt.Errorf("--since: %w", err)
	}
	files, err := sigmaFiles(args)
	if err != nil {
		return err
	}
	run := sigmaImport{read: len(files), leftOut: map[string][]string{}, matches: map[string]int{}}
	run.target = rulesDir
	if run.target == "" {
		run.target = filepath.Join(filepath.Dir(dbPath), defaultRulesFolder)
	}
	if err := run.convert(files); err != nil {
		return err
	}
	if err := run.check(cmd.Context(), time.Now().Add(-span)); err != nil {
		return err
	}
	run.sort()
	if !sigmaDryRun {
		if err := run.write(); err != nil {
			return err
		}
	}
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")
	run.report(w)
	return nil
}

func sigmaFiles(roots []string) ([]string, error) {
	var files []string
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			ext := filepath.Ext(path)
			if !entry.IsDir() && (ext == ".yml" || ext == ".yaml") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("read Sigma rules: %w", err)
		}
	}
	if len(files) == 0 {
		return nil, errors.New("no .yml or .yaml files found")
	}
	sort.Strings(files)
	return files, nil
}

func (s *sigmaImport) convert(files []string) error {
	seen := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read %s: %w", file, err)
		}
		converted, err := sigma.Convert(data)
		switch {
		case err != nil:
			s.leftOut[sigmaReason(err)] = append(s.leftOut[sigmaReason(err)], file)
		case seen[converted.ID]:
			s.leftOut["another rule has the same title"] = append(s.leftOut["another rule has the same title"], file)
		default:
			seen[converted.ID] = true
			s.converted = append(s.converted, converted)
		}
	}
	return nil
}

func sigmaReason(err error) string {
	text := err.Error()
	for _, known := range []error{sigma.ErrUnsupported, sigma.ErrNotProgramRun, sigma.ErrRetired} {
		if at := strings.Index(text, known.Error()); at >= 0 && errors.Is(err, known) {
			return text[at:]
		}
	}
	return text
}

func (s *sigmaImport) check(ctx context.Context, since time.Time) (err error) {
	if _, statErr := os.Stat(dbPath); statErr != nil || len(s.converted) == 0 {
		return nil
	}
	provider, err := openProvider(ctx, true)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	rules := make([]detect.Rule, 0, len(s.converted))
	for _, converted := range s.converted {
		rules = append(rules, converted.Rule)
	}
	s.matches, s.examined, err = detect.CountMatches(ctx, provider.GetDB(), rules, since)
	if err != nil {
		return err
	}
	s.checked = true
	return nil
}

func (s *sigmaImport) sort() {
	for _, converted := range s.converted {
		if s.matches[converted.ID] > sigmaMaxMatches {
			s.refused = append(s.refused, converted)
			continue
		}
		s.accepted = append(s.accepted, converted)
	}
}

func (s *sigmaImport) write() error {
	if len(s.accepted) == 0 {
		return nil
	}
	if err := os.MkdirAll(s.target, 0o755); err != nil {
		return fmt.Errorf("make the rules folder: %w", err)
	}
	kept := s.accepted[:0:0]
	for _, converted := range s.accepted {
		path := filepath.Join(s.target, converted.ID+".yaml")
		if old, err := os.ReadFile(path); err == nil && !bytes.Contains(old, []byte("origin: "+detect.OriginSigma)) {
			s.leftOut["your rules folder has a rule file with the same name that is not an import"] = append(
				s.leftOut["your rules folder has a rule file with the same name that is not an import"], path)
			continue
		}
		if err := os.WriteFile(path, converted.YAML, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
		kept = append(kept, converted)
	}
	s.accepted = kept
	if _, err := loadRulesFrom(s.target, filepath.Dir(dbPath)); err != nil {
		return fmt.Errorf("the rules folder does not load after the import: %w", err)
	}
	return nil
}

func (s *sigmaImport) report(w *textout.Writer) {
	w.Printf("Read %d Sigma rule files. Converted %d.\n", s.read, len(s.converted))
	if s.checked {
		w.Printf("Checked the converted rules against %d stored events from the last %s.\n", s.examined, sigmaSince)
	} else if len(s.converted) > 0 {
		w.Printf("No database at %s: the rules were not checked against stored events.\n", dbPath)
	}
	if len(s.refused) > 0 {
		w.Printf("Left out %d rules that match more than %d stored events:\n", len(s.refused), sigmaMaxMatches)
		for _, refused := range s.refused {
			w.Printf("  %6d events  %s\n", s.matches[refused.ID], refused.ID)
		}
	}
	s.reportLeftOut(w)
	if sigmaDetails {
		for _, accepted := range s.accepted {
			if n := s.matches[accepted.ID]; n > 0 {
				w.Printf("matches %d stored events, imported: %s\n", n, accepted.ID)
			}
		}
	}
	if sigmaDryRun {
		w.Printf("Dry run: %d rules would be written to %s.\n", len(s.accepted), s.target)
		return
	}
	w.Printf("Wrote %d rules to %s.\n", len(s.accepted), s.target)
	if len(s.accepted) > 0 {
		w.Println("Run 'ravnd rules reload' to make the running server use them.")
	}
}

func (s *sigmaImport) reportLeftOut(w *textout.Writer) {
	reasons := make([]string, 0, len(s.leftOut))
	total := 0
	for reason, files := range s.leftOut {
		reasons = append(reasons, reason)
		total += len(files)
	}
	if total == 0 {
		return
	}
	sort.Slice(reasons, func(i, j int) bool {
		if len(s.leftOut[reasons[i]]) != len(s.leftOut[reasons[j]]) {
			return len(s.leftOut[reasons[i]]) > len(s.leftOut[reasons[j]])
		}
		return reasons[i] < reasons[j]
	})
	w.Printf("Not converted: %d.\n", total)
	for _, reason := range reasons {
		w.Printf("  %4d  %s\n", len(s.leftOut[reason]), reason)
		if sigmaDetails {
			for _, file := range s.leftOut[reason] {
				w.Printf("          %s\n", file)
			}
		}
	}
}
