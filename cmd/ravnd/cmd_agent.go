package main

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/agentauth"
	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/textout"
)

var agentCmd = &cobra.Command{
	Use:   "agent",
	Short: "Manage log agents",
}

var agentTokenCmd = &cobra.Command{
	Use:   "token",
	Short: "Create, list and revoke agent tokens",
	Long: `Each agent sends its logs with a bearer token. A token belongs to one agent id.
ravnd stores only a hash of each token, so a token is shown once, when you create it.`,
}

var agentTokenCreateCmd = &cobra.Command{
	Use:     "create <agent-id>",
	Short:   "Create a token for one agent and print it once",
	Example: "  ravnd agent token create jetson01",
	Args:    cobra.ExactArgs(1),
	RunE:    runAgentTokenCreate,
}

var agentTokenListCmd = &cobra.Command{
	Use:   "list",
	Short: "List agent tokens (never shows the token values)",
	Args:  cobra.NoArgs,
	RunE:  runAgentTokenList,
}

var agentTokenRevokeCmd = &cobra.Command{
	Use:   "revoke <token-id>",
	Short: "Revoke a token. The agent that uses it can no longer send logs.",
	Args:  cobra.ExactArgs(1),
	RunE:  runAgentTokenRevoke,
}

func init() {
	agentTokenCmd.AddCommand(agentTokenCreateCmd, agentTokenListCmd, agentTokenRevokeCmd)
	agentCmd.AddCommand(agentTokenCmd)
	rootCmd.AddCommand(agentCmd)
}

func runAgentTokenCreate(cmd *cobra.Command, args []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := provider.RunMigrations(cmd.Context()); err != nil {
		return fmt.Errorf("migrate database: %w", err)
	}
	tok, plain, err := agentauth.NewStore(provider.GetDB()).Create(cmd.Context(), args[0])
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	w := textout.New(cmd.OutOrStdout())
	w.Printf("Token id: %s\n", tok.ID)
	w.Printf("Agent:    %s\n", tok.AgentID)
	w.Printf("Token:    %s\n", plain)
	w.Println("Put the token in the agent config as \"token\". ravnd cannot show it again.")
	return w.Close()
}

func runAgentTokenList(cmd *cobra.Command, _ []string) (err error) {
	provider, err := openProvider(cmd.Context(), true)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	tokens, err := agentauth.NewStore(provider.GetDB()).List(cmd.Context())
	if err != nil {
		return fmt.Errorf("list tokens: %w", err)
	}
	w := textout.NewTable(cmd.OutOrStdout())
	w.Printf("ID\tAGENT\tCREATED\tLAST USED\tREVOKED\n")
	for _, tok := range tokens {
		w.Printf("%s\t%s\t%s\t%s\t%s\n", tok.ID, tok.AgentID, tok.CreatedAt.Format(time.RFC3339), timeOrDash(tok.LastUsedAt), timeOrDash(tok.RevokedAt))
	}
	return w.Close()
}

func runAgentTokenRevoke(cmd *cobra.Command, args []string) (err error) {
	provider, err := openProvider(cmd.Context(), false)
	if err != nil {
		return err
	}
	defer closer.Join(&err, provider, "database")
	if err := agentauth.NewStore(provider.GetDB()).Revoke(cmd.Context(), args[0]); err != nil {
		return fmt.Errorf("revoke token %s: %w", args[0], err)
	}
	w := textout.New(cmd.OutOrStdout())
	w.Printf("Revoked token %s.\n", args[0])
	return w.Close()
}

func timeOrDash(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}
