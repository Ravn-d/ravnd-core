package watches

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Ravn-d/ravnd-core/internal/closer"
)

const (
	PasswdPath = "/etc/passwd"
	ListPath   = "/etc/ravnd/watch.list"
	RulesPath  = "/etc/audit/rules.d/ravnd-files.rules"
)

var ErrLocked = errors.New("the audit rules are locked (-e 2); the new watches load at the next boot")

var homeItems = []string{".ssh", ".aws", ".config/gcloud", ".azure", ".kube", ".docker/config.json", ".netrc", ".gnupg"}

var systemPaths = []string{"/etc/shadow", "/etc/sudoers", "/etc/sudoers.d"}

var permKeys = []struct{ perm, key string }{
	{"r", "ravnd_file_read"},
	{"w", "ravnd_file_write"},
	{"a", "ravnd_file_attr"},
}

type Result struct {
	Paths   int
	Changed bool
	Loaded  bool
}

func Paths(passwd, list string) ([]string, error) {
	homes, err := loginHomes(passwd)
	if err != nil {
		return nil, err
	}
	candidates := slices.Clone(systemPaths)
	for _, home := range homes {
		for _, item := range homeItems {
			candidates = append(candidates, filepath.Join(home, item))
		}
	}
	extra, err := listPaths(list)
	if err != nil {
		return nil, err
	}
	candidates = append(candidates, extra...)
	var paths []string
	for _, path := range candidates {
		if usable(path) {
			paths = append(paths, filepath.Clean(path))
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func loginHomes(passwd string) ([]string, error) {
	data, err := os.ReadFile(passwd)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", passwd, err)
	}
	var homes []string
	for line := range strings.Lines(string(data)) {
		fields := strings.Split(strings.TrimRight(line, "\n"), ":")
		if len(fields) < 7 {
			continue
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || (uid != 0 && (uid < 1000 || uid >= 65534)) {
			continue
		}
		shell := fields[6]
		if strings.HasSuffix(shell, "nologin") || strings.HasSuffix(shell, "false") {
			continue
		}
		homes = append(homes, fields[5])
	}
	return homes, nil
}

func listPaths(list string) (paths []string, err error) {
	f, err := os.Open(list)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", list, err)
	}
	defer closer.Join(&err, f, list)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "/") {
			paths = append(paths, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", list, err)
	}
	return paths, nil
}

func usable(path string) bool {
	if !filepath.IsAbs(path) || strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&fs.ModeSymlink == 0
}

func Rules(paths []string) string {
	var b strings.Builder
	b.WriteString("## Written by ravnd-agent -watches. Changes here are overwritten.\n")
	for _, path := range paths {
		for _, pk := range permKeys {
			fmt.Fprintf(&b, "-w %s -p %s -k %s\n", path, pk.perm, pk.key)
		}
	}
	return b.String()
}

func Write(rulesPath, content string) (bool, error) {
	old, err := os.ReadFile(rulesPath)
	if err == nil && string(old) == content {
		return false, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, fmt.Errorf("read %s: %w", rulesPath, err)
	}
	tmp, err := writeTemp(filepath.Dir(rulesPath), content)
	if err != nil {
		return false, fmt.Errorf("write the watch rules: %w", err)
	}
	if err := os.Rename(tmp, rulesPath); err != nil {
		return false, errors.Join(fmt.Errorf("write the watch rules: %w", err), os.Remove(tmp))
	}
	return true, nil
}

func writeTemp(dir, content string) (string, error) {
	tmp, err := os.CreateTemp(dir, ".ravnd-files-")
	if err != nil {
		return "", fmt.Errorf("create a file in %s: %w", dir, err)
	}
	path := tmp.Name()
	_, werr := tmp.WriteString(content)
	err = errors.Join(werr, tmp.Close())
	if err == nil {
		err = os.Chmod(path, 0o640)
	}
	if err != nil {
		return "", errors.Join(fmt.Errorf("write %s: %w", path, err), os.Remove(path))
	}
	return path, nil
}

func Loaded() bool {
	out, err := exec.Command("auditctl", "-l").Output()
	return err == nil && bytes.Contains(out, []byte("-k ravnd_file_read"))
}

func Load(rulesPath string, hasRules bool) error {
	status, err := exec.Command("auditctl", "-s").Output()
	if err != nil {
		return fmt.Errorf("auditctl -s: %w", err)
	}
	if bytes.Contains(status, []byte("enabled 2")) {
		return ErrLocked
	}
	if _, err := exec.LookPath("augenrules"); err == nil {
		if err := command("augenrules", "--load"); err != nil || !hasRules || Loaded() {
			return err
		}
		return command("auditctl", "-R", rulesPath)
	}
	for _, pk := range permKeys {
		if err := command("auditctl", "-D", "-k", pk.key); err != nil {
			return err
		}
	}
	return command("auditctl", "-R", rulesPath)
}

func command(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return nil
}

func Apply(passwd, list, rulesPath string, load bool) (Result, error) {
	paths, err := Paths(passwd, list)
	if err != nil {
		return Result{}, err
	}
	changed, err := Write(rulesPath, Rules(paths))
	result := Result{Paths: len(paths), Changed: changed}
	if err != nil || !load {
		return result, err
	}
	if !changed && (len(paths) == 0 || Loaded()) {
		return result, nil
	}
	if err := Load(rulesPath, len(paths) > 0); err != nil {
		return result, err
	}
	result.Loaded = true
	return result, nil
}
