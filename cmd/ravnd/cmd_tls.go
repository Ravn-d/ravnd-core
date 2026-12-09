package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/Ravn-d/ravnd-core/internal/textout"
	"github.com/Ravn-d/ravnd-core/internal/tlscert"
)

var tlsCmd = &cobra.Command{
	Use:   "tls",
	Short: "Show the TLS certificate that agents pin",
}

var tlsFingerprintCmd = &cobra.Command{
	Use:   "fingerprint",
	Short: "Print the SHA-256 fingerprint of the ravnd TLS certificate",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		fingerprint, err := tlscert.ReadFingerprint(tlsDir())
		if err != nil {
			return fmt.Errorf("no certificate yet in %s (run 'ravnd start' once): %w", tlsDir(), err)
		}
		w := textout.New(cmd.OutOrStdout())
		w.Println(fingerprint)
		return w.Close()
	},
}

func init() {
	tlsFingerprintCmd.Flags().StringVar(&startTLSDir, "tls-dir", "", "directory of the TLS certificate (default: tls next to the database)")
	tlsCmd.AddCommand(tlsFingerprintCmd)
	rootCmd.AddCommand(tlsCmd)
}
