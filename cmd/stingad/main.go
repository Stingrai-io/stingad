// Command stingad is the CLI entry point for the StingAD Active Directory
// assessment toolkit. Individual command definitions live in the sibling
// cmd_*.go files; this file wires up the root command and persistent flags.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/models"
)

// Build-time variables. Injected via -ldflags by Makefile / GoReleaser.
var (
	Version = "1.0.0"
	Commit  = "none"
	Date    = "unknown"
)

// passwordEnvVar is the environment variable name used to pass a password
// without exposing it on the command line.
const passwordEnvVar = "STINGAD_PASSWORD"

var (
	domain        string
	dcIP          string
	username      string
	password      string
	hash          string
	passwordStdin bool
	dnsServer     string
	verbose       bool
	outputFormat  string
	logFile       string

	useLDAPS       bool
	useStartTLS    bool
	noTLS          bool
	ldapVerifyCert bool

	// stdinReader is overridable for tests.
	stdinReader io.Reader = os.Stdin

	config models.Config
)

var rootCmd = &cobra.Command{
	Use:   "stingad",
	Short: "StingAD — Active Directory assessment toolkit",
	Long: `StingAD is an Active Directory penetration testing toolkit
maintained by Stingrai.io. For authorized assessments only — see LICENSE
and SECURITY.md.`,
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		output.SetVerbose(verbose)

		if logFile != "" {
			if err := output.EnableLogging(logFile); err != nil {
				output.PrintError("Failed to enable logging: %v", err)
			}
		}

		switch outputFormat {
		case "json":
			output.SetOutputFormat(models.OutputFormatJSON)
		case "csv":
			output.SetOutputFormat(models.OutputFormatCSV)
		default:
			output.SetOutputFormat(models.OutputFormatText)
		}

		resolved, err := resolvePassword(password, passwordStdin, os.Getenv(passwordEnvVar), stdinReader)
		if err != nil {
			output.PrintError("Failed to read password: %v", err)
			os.Exit(1)
		}
		password = resolved

		tlsMode := "auto"
		switch {
		case noTLS:
			tlsMode = "plaintext"
		case useStartTLS:
			tlsMode = "starttls"
		case useLDAPS:
			tlsMode = "ldaps"
		}

		config = models.Config{
			Domain:           domain,
			DomainController: dcIP,
			Username:         username,
			Password:         password,
			Hash:             hash,
			DNS:              dnsServer,
			Verbose:          verbose,
			OutputFormat:     models.OutputFormat(outputFormat),
			OutputFile:       logFile,
			TLSMode:          tlsMode,
			TLSInsecure:      !ldapVerifyCert,
		}

		if err := auth.Initialize(&config); err != nil {
			output.PrintError("Failed to initialize: %v", err)
			os.Exit(1)
		}
	},
	PersistentPostRun: func(cmd *cobra.Command, args []string) {
		if ctx := auth.GetContext(); ctx != nil {
			ctx.Close()
		}
		output.DisableLogging()
	},
}

// resolvePassword resolves the effective password from (in precedence order):
//  1. --password flag, if non-empty
//  2. stdin, if --password-stdin was set
//  3. STINGAD_PASSWORD env var
//  4. empty (caller decides whether that's an error)
//
// It is exported (lower-case but package-scoped) and pure to keep it testable.
func resolvePassword(flagVal string, stdinFlag bool, envVal string, r io.Reader) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if stdinFlag {
		buf, err := io.ReadAll(bufio.NewReader(r))
		if err != nil {
			return "", fmt.Errorf("read stdin: %w", err)
		}
		// Strip trailing newline only — preserve any other whitespace, since
		// some passwords legitimately contain it.
		return strings.TrimRight(string(buf), "\r\n"), nil
	}
	if envVal != "" {
		return envVal, nil
	}
	return "", nil
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&domain, "domain", "d", "", "Target domain FQDN (e.g., evilcorp.net)")
	rootCmd.PersistentFlags().StringVarP(&dcIP, "dc-ip", "c", "", "Domain Controller IP address")
	rootCmd.PersistentFlags().StringVarP(&username, "user", "u", "", "Username for authentication")
	rootCmd.PersistentFlags().StringVarP(&password, "password", "p", "", "Password (avoid on shared hosts; prefer --password-stdin or $"+passwordEnvVar+")")
	rootCmd.PersistentFlags().BoolVar(&passwordStdin, "password-stdin", false, "Read password from stdin (no trailing newline)")
	rootCmd.PersistentFlags().StringVar(&hash, "hash", "", "NT hash for pass-the-hash (hex; alternative to --password)")
	rootCmd.PersistentFlags().StringVar(&dnsServer, "dns", "", "Custom DNS server")
	rootCmd.PersistentFlags().BoolVar(&useLDAPS, "ldaps", false, "Force LDAPS (TLS on port 636)")
	rootCmd.PersistentFlags().BoolVar(&useStartTLS, "start-tls", false, "Force StartTLS on port 389")
	rootCmd.PersistentFlags().BoolVar(&noTLS, "no-tls", false, "Force plaintext LDAP on 389 (read-only; password/key writes will be refused by the DC)")
	rootCmd.PersistentFlags().BoolVar(&ldapVerifyCert, "ldap-verify-cert", false, "Verify the DC's TLS certificate (default: skip — AD DCs use self-signed/internal-CA certs)")
	rootCmd.MarkFlagsMutuallyExclusive("ldaps", "start-tls", "no-tls")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "text", "Output format (text, json, csv)")
	rootCmd.PersistentFlags().StringVarP(&logFile, "log", "l", "", "Log file path")
}

func main() {
	output.PrintBanner()

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
