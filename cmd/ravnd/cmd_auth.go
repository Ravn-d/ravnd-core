package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/closer"
	"github.com/Ravn-d/ravnd-core/internal/config"
	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/pkg/auth/device"
	"github.com/Ravn-d/ravnd-core/pkg/auth/keyring"
)

var authCmd = &cobra.Command{
	Use:   "auth",
	Short: "Authentication management",
	Long:  `Manage authentication with Ravnd cloud services.`,
}

var authLoginCmd = &cobra.Command{
	Use:   "login",
	Short: "Authenticate using OAuth device flow",
	Long: `Authenticate with Ravnd cloud using OAuth 2.0 Device Flow.

This will display a URL and code to enter in your browser.
Your credentials are stored securely in the OS keyring.`,
	RunE: runAuthLogin,
}

var authStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show authentication status",
	RunE:  runAuthStatus,
}

var authLogoutCmd = &cobra.Command{
	Use:   "logout",
	Short: "Remove stored credentials",
	RunE:  runAuthLogout,
}

func deviceFlowConfig() (device.Config, error) {
	cfg, err := config.Load()
	if err != nil {
		return device.Config{}, fmt.Errorf("failed to load config: %w", err)
	}
	switch {
	case !cfg.Auth0.Enabled:
		return device.Config{}, errors.New("auth0 is not enabled in config")
	case cfg.Auth0.Domain == "":
		return device.Config{}, errors.New("auth0 domain is not configured (set auth0.domain in configs/server.yaml)")
	case cfg.Auth0.ClientID == "":
		return device.Config{}, errors.New("auth0 client_id is not configured (set auth0.client_id in configs/server.yaml)")
	}
	flowCfg := device.Config{
		AuthorizationEndpoint: fmt.Sprintf("https://%s/oauth/device/code", cfg.Auth0.Domain),
		TokenEndpoint:         fmt.Sprintf("https://%s/oauth/token", cfg.Auth0.Domain),
		ClientID:              cfg.Auth0.ClientID,
		Scopes:                []string{"openid", "profile", "offline_access"},
	}
	if cfg.Auth0.Audience != "" {
		flowCfg.Scopes = append(flowCfg.Scopes, "audience:"+cfg.Auth0.Audience)
	}
	return flowCfg, nil
}

func runAuthLogin(cmd *cobra.Command, _ []string) (err error) {
	flowCfg, err := deviceFlowConfig()
	if err != nil {
		return err
	}
	flow := device.NewFlow(flowCfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deviceCode, err := flow.RequestDeviceCode(ctx)
	if err != nil {
		return fmt.Errorf("failed to start device flow: %w", err)
	}

	w := textout.New(cmd.OutOrStdout())
	defer closer.JoinFunc(&err, w.Close, "output")

	w.Println("OAuth Device Flow Authentication")
	w.Println("================================")
	w.Println()
	if deviceCode.VerificationURIComplete != "" {
		w.Printf("Visit:  %s\n", deviceCode.VerificationURIComplete)
	} else {
		w.Printf("Visit:  %s\n", deviceCode.VerificationURI)
		w.Printf("Code:   %s\n", deviceCode.UserCode)
	}
	w.Println()
	w.Println("Waiting for authorization...")

	token, err := flow.PollForToken(ctx, deviceCode)
	if err != nil {
		return fmt.Errorf("authorization failed: %w", err)
	}

	storedToken := &keyring.StoredToken{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.TokenType,
		ExpiresAt:    time.Now().Add(time.Duration(token.ExpiresIn) * time.Second),
	}
	if err := keyring.NewStore().Save(storedToken); err != nil {
		return fmt.Errorf("failed to store credentials: %w", err)
	}

	w.Println("\nAuthenticated successfully. Credentials stored in OS keyring.")
	return nil
}

func runAuthStatus(cmd *cobra.Command, _ []string) error {
	token, err := keyring.NewStore().Load()
	if err != nil {
		status := map[string]interface{}{
			"authenticated": false,
			"message":       "No credentials found",
		}
		return outputResults(cmd.OutOrStdout(), status, outputFormat)
	}

	expired := time.Now().After(token.ExpiresAt)
	status := map[string]interface{}{
		"authenticated": !expired,
		"token_type":    token.TokenType,
		"expires_at":    token.ExpiresAt,
		"expired":       expired,
	}
	if expired {
		status["message"] = "Token has expired"
	}
	return outputResults(cmd.OutOrStdout(), status, outputFormat)
}

func runAuthLogout(cmd *cobra.Command, _ []string) error {
	if err := keyring.NewStore().Delete(); err != nil {
		return fmt.Errorf("failed to remove credentials: %w", err)
	}
	w := textout.New(cmd.OutOrStdout())
	w.Println("Logged out successfully.")
	return w.Close()
}
