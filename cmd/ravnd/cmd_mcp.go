package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	ravndmcp "github.com/Ravn-d/ravnd-core/pkg/mcp"
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "MCP server for AI integration",
	Long: `Model Context Protocol (MCP) integration with Claude.

This enables AI assistants like Claude to query your local logs
without the data ever leaving your machine.

Run 'ravnd mcp setup' to configure the integration.`,
	RunE: runMCPSetup,
}

var mcpSetupCmd = &cobra.Command{
	Use:   "setup",
	Short: "Configure MCP integration with Claude",
	Long:  `Detects Claude Desktop or Claude Code and configures the MCP server automatically.`,
	RunE:  runMCPSetup,
}

var mcpStartCmd = &cobra.Command{
	Use:    "start",
	Short:  "Start the MCP server (used by MCP clients)",
	Hidden: true,
	RunE:   runMCPStart,
}

var mcpStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check MCP configuration status",
	RunE:  runMCPStatus,
}

var (
	mcpTransport string
	mcpReadOnly  bool
)

type mcpClientConfig struct {
	name string
	path string
}

func mcpConfigPaths() ([]mcpClientConfig, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("find home directory: %w", err)
	}
	paths := []mcpClientConfig{
		{"Claude Code", filepath.Join(home, ".claude", "settings.json")},
	}

	switch runtime.GOOS {
	case "darwin":
		paths = append(paths, mcpClientConfig{"Claude Desktop",
			filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")})
	case "linux":
		paths = append(paths, mcpClientConfig{"Claude Desktop",
			filepath.Join(home, ".config", "claude", "claude_desktop_config.json")})
	case "windows":
		if appData := os.Getenv("APPDATA"); appData != "" {
			paths = append(paths, mcpClientConfig{"Claude Desktop",
				filepath.Join(appData, "Claude", "claude_desktop_config.json")})
		}
	}

	return paths, nil
}

func findBinary() string {
	if path, err := exec.LookPath("ravnd"); err == nil {
		if abs, err := filepath.Abs(path); err == nil {
			return abs
		}
		return path
	}
	if exe, err := os.Executable(); err == nil {
		return exe
	}
	return "ravnd"
}

func runMCPSetup(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	w.Println("\033[0;34m[*]\033[0m Detecting MCP clients...")

	configPaths, err := mcpConfigPaths()
	if err != nil {
		return err
	}
	binaryPath := findBinary()
	var configured []string

	for _, cp := range configPaths {
		if err := configureMCPClient(cp.path, binaryPath); err != nil {
			w.Printf("\033[1;33m[!]\033[0m %s: %s\n", cp.name, err)
			continue
		}
		configured = append(configured, cp.name)
	}

	if len(configured) == 0 {
		printManualMCPConfig(w, binaryPath)
		return nil
	}

	w.Println()
	for _, name := range configured {
		w.Printf("\033[0;32m[+]\033[0m Configured %s\n", name)
	}
	w.Printf("\033[0;34m[*]\033[0m Binary: %s\n", binaryPath)
	w.Printf("\033[0;34m[*]\033[0m Database: %s\n", dbPath)
	w.Println()
	w.Println("Restart your MCP client to activate the integration.")
	return nil
}

func printManualMCPConfig(w *textout.Writer, binaryPath string) {
	w.Println("\033[0;31m[-]\033[0m No MCP clients found.")
	w.Println()
	w.Println("Install Claude Desktop or Claude Code, then run this command again.")
	w.Println()
	w.Println("Or configure manually by adding to your MCP client config:")
	w.Println()
	w.Printf("  {\n    \"mcpServers\": {\n      \"ravnd\": {\n        \"command\": \"%s\",\n        \"args\": [\"mcp\", \"start\", \"--db-path\", \"%s\"]\n      }\n    }\n  }\n", binaryPath, dbPath)
}

func configureMCPClient(configPath, binaryPath string) error {
	existing := make(map[string]interface{})

	data, err := os.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("not installed (no config at %s)", configPath)
		}
		return fmt.Errorf("cannot read config: %w", err)
	}

	if len(data) > 0 {
		if err := json.Unmarshal(data, &existing); err != nil {
			return fmt.Errorf("cannot parse config: %w", err)
		}
	}

	mcpServers, ok := existing["mcpServers"].(map[string]interface{})
	if !ok {
		mcpServers = make(map[string]interface{})
	}

	mcpServers["ravnd"] = map[string]interface{}{
		"command": binaryPath,
		"args":    []string{"mcp", "start", "--db-path", dbPath},
	}
	existing["mcpServers"] = mcpServers

	out, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot marshal config: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(configPath), 0o755); err != nil {
		return fmt.Errorf("cannot create config directory: %w", err)
	}

	if err := os.WriteFile(configPath, append(out, '\n'), 0o644); err != nil {
		return fmt.Errorf("cannot write config: %w", err)
	}

	return nil
}

func runMCPStart(cmd *cobra.Command, _ []string) (err error) {
	ctx := cmd.Context()

	provider, err := openProvider(ctx, true)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")

	secCfg := ravndmcp.DefaultSecurityConfig()
	secCfg.ReadOnly = mcpReadOnly
	security := ravndmcp.NewSecurityMiddleware(secCfg)

	handler := ravndmcp.NewHandler(mcpReadOnly)
	handler.SetVersion(version)
	tools := ravndmcp.NewTools(provider.GetDB(), mcpReadOnly, security)
	tools.RegisterAll(handler)

	transport := ravndmcp.TransportStdio
	if mcpTransport == "http" {
		transport = ravndmcp.TransportHTTP
	}

	server := ravndmcp.NewServer(handler, ravndmcp.ServerConfig{
		Transport: transport,
		ReadOnly:  mcpReadOnly,
	})

	return server.Start(ctx)
}

func mcpClientHasRavnd(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return false
	}
	mcpServers, ok := cfg["mcpServers"].(map[string]interface{})
	if !ok {
		return false
	}
	_, ok = mcpServers["ravnd"]
	return ok
}

func runMCPStatus(cmd *cobra.Command, _ []string) (err error) {
	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	configPaths, err := mcpConfigPaths()
	if err != nil {
		return err
	}

	found := false
	for _, cp := range configPaths {
		if mcpClientHasRavnd(cp.path) {
			w.Printf("\033[0;32m[+]\033[0m %s: configured (%s)\n", cp.name, cp.path)
			found = true
		}
	}

	if !found {
		w.Println("\033[1;33m[!]\033[0m Ravnd MCP is not configured in any client.")
		w.Println("    Run: ravnd mcp setup")
		return nil
	}

	if _, statErr := os.Stat(dbPath); statErr != nil {
		w.Printf("\033[1;33m[!]\033[0m Database not found at %s\n", dbPath)
		w.Println("    Run: ravnd init")
	} else {
		w.Printf("\033[0;32m[+]\033[0m Database: %s\n", dbPath)
	}
	return nil
}
