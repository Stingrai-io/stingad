package main

import (
	"os"

	"github.com/spf13/cobra"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/adcs"
	"github.com/stingrai-io/stingad/pkg/ldap"
	"github.com/stingrai-io/stingad/pkg/smb"
)

var domainInfoCmd = &cobra.Command{
	Use:   "domain-info",
	Short: "Get domain information",
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.GetDomainInfo(); err != nil {
			output.PrintError("Domain info failed: %v", err)
			os.Exit(1)
		}
	},
}

var passwordPolicyCmd = &cobra.Command{
	Use:   "password-policy",
	Short: "Get domain password policy",
	Long: `Retrieve the domain password policy including lockout threshold,
password complexity requirements, and age limits.`,
	Example: `  # Get password policy
  stingad -d corp.local -c 10.10.10.10 -u bob -p Pass123 password-policy`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.GetPasswordPolicy(); err != nil {
			output.PrintError("Password policy retrieval failed: %v", err)
			os.Exit(1)
		}
	},
}

var delegationCmd = &cobra.Command{
	Use:   "enum-delegation",
	Short: "Find accounts with delegation configured",
	Long: `Enumerate accounts with unconstrained, constrained, or resource-based
constrained delegation. Unconstrained delegation = instant DA if compromised!`,
	Example: `  # Find all delegation
  stingad -d corp.local -c 10.10.10.10 -u bob -p Pass123 enum-delegation`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateDelegation(); err != nil {
			output.PrintError("Delegation enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var psoCmd = &cobra.Command{
	Use:   "enum-pso",
	Short: "Enumerate Password Settings Objects",
	Long: `List fine-grained password policies (PSOs) that override the default
domain policy for specific users or groups.`,
	Example: `  # Enumerate PSOs
  stingad -d corp.local -c 10.10.10.10 -u bob -p Pass123 enum-pso`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumeratePSO(); err != nil {
			output.PrintError("PSO enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var smbSigningCmd = &cobra.Command{
	Use:   "check-smb-signing",
	Short: "Check SMB signing configuration",
	Long: `Scan domain computers for SMB signing status. Identifies hosts vulnerable
to NTLM relay attacks.`,
	Example: `  stingad check-smb-signing
  stingad check-smb-signing --target DC01.corp.local`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if err := smb.CheckSMBSigning(target); err != nil {
			output.PrintError("SMB signing check failed: %v", err)
			os.Exit(1)
		}
	},
}

var certTemplatesCmd = &cobra.Command{
	Use:   "enum-cert-templates",
	Short: "Enumerate ADCS certificate templates",
	Long: `Scan Active Directory Certificate Services for certificate templates.
Identifies templates vulnerable to ESC1, ESC2, ESC3 privilege escalation.`,
	Example: `  stingad enum-cert-templates
  stingad enum-cert-templates -v`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := adcs.EnumerateCertificateTemplates(); err != nil {
			output.PrintError("Certificate template enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumSessionsCmd = &cobra.Command{
	Use:   "enum-sessions",
	Short: "Enumerate user sessions on computers",
	Long: `Find active user sessions across domain computers using NetSessionEnum RPC.
Requires administrative privileges on target computers.`,
	Example: `  stingad enum-sessions
  stingad enum-sessions --target DC01
  stingad enum-sessions --filter-user "Administrator"`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		filterUser, _ := cmd.Flags().GetString("filter-user")
		if err := smb.EnumerateSessions(target, filterUser); err != nil {
			output.PrintError("Session enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var checkLDAPSigningCmd = &cobra.Command{
	Use:     "check-ldap-signing",
	Short:   "Check LDAP signing and channel binding configuration",
	Long:    `Test LDAP security configuration to identify LDAP relay attack opportunities.`,
	Example: `  stingad check-ldap-signing`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.CheckLDAPSigning(); err != nil {
			output.PrintError("LDAP signing check failed: %v", err)
			os.Exit(1)
		}
	},
}

var dumpGMSACmd = &cobra.Command{
	Use:   "dump-gmsa",
	Short: "Dump Group Managed Service Account passwords",
	Long: `Retrieve and decrypt gMSA (Group Managed Service Account) passwords.
Requires permission to read msDS-ManagedPassword.`,
	Example: `  stingad dump-gmsa
  stingad dump-gmsa --target svc_sql$`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if err := ldap.DumpGMSA(target); err != nil {
			output.PrintError("gMSA dump failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumDCsCmd = &cobra.Command{
	Use:   "enum-dcs",
	Short: "Enumerate domain controllers",
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateDomainControllers(); err != nil {
			output.PrintError("DC enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumUsersCmd = &cobra.Command{
	Use:   "enum-users",
	Short: "Enumerate domain users",
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateUsers(); err != nil {
			output.PrintError("User enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumComputersCmd = &cobra.Command{
	Use:   "enum-computers",
	Short: "Enumerate domain computers",
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateComputers(); err != nil {
			output.PrintError("Computer enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var domainTrustsCmd = &cobra.Command{
	Use:   "domain-trusts",
	Short: "Enumerate domain trusts",
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateDomainTrusts(); err != nil {
			output.PrintError("Trust enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumGPOCmd = &cobra.Command{
	Use:   "enum-gpo",
	Short: "Enumerate Group Policy Objects",
	Long:  `Enumerate all GPOs and check for misconfigurations.`,
	Example: `  stingad enum-gpo
  stingad -v enum-gpo`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateGPOs(); err != nil {
			output.PrintError("GPO enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var findSharesCmd = &cobra.Command{
	Use:   "find-shares",
	Short: "Find and enumerate SMB shares across domain computers",
	Long: `Actively connect to domain computers via SMB and enumerate all accessible shares.
Tests read access to each discovered share.`,
	Example: `  stingad find-shares
  stingad find-shares --target DC01.corp.local`,
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if err := smb.FindShares(target); err != nil {
			output.PrintError("Share enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var lapsCmd = &cobra.Command{
	Use:   "laps",
	Short: "Read LAPS passwords from computers",
	Run: func(cmd *cobra.Command, args []string) {
		target, _ := cmd.Flags().GetString("target")
		if err := ldap.ReadLAPS(target); err != nil {
			output.PrintError("LAPS reading failed: %v", err)
			os.Exit(1)
		}
	},
}

var findPasswordsCmd = &cobra.Command{
	Use:     "find-passwords",
	Short:   "Search for passwords in user descriptions and comments",
	Long:    `Hunt for passwords stored in LDAP attributes like description, info, and comment fields.`,
	Example: `  stingad find-passwords`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.FindPasswordsInDescription(); err != nil {
			output.PrintError("Password search failed: %v", err)
			os.Exit(1)
		}
	},
}

var adminSDHolderCmd = &cobra.Command{
	Use:   "admin-sdholder",
	Short: "Identify AdminSDHolder protected accounts",
	Long:  `Find privileged accounts protected by the AdminSDHolder mechanism (adminCount=1).`,
	Example: `  stingad admin-sdholder
  stingad -v admin-sdholder`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.FindAdminSDHolder(); err != nil {
			output.PrintError("AdminSDHolder check failed: %v", err)
			os.Exit(1)
		}
	},
}

var findEmptyPasswordsCmd = &cobra.Command{
	Use:     "find-empty-passwords",
	Short:   "Find accounts with PASSWD_NOTREQD flag",
	Long:    `Search for user accounts that don't require passwords.`,
	Example: `  stingad find-empty-passwords`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.FindEmptyPasswords(); err != nil {
			output.PrintError("Empty password search failed: %v", err)
			os.Exit(1)
		}
	},
}

var findACLsCmd = &cobra.Command{
	Use:   "find-acls",
	Short: "Find objects with exploitable ACL permissions",
	Long: `Analyze DACLs of Active Directory objects to identify privilege escalation
opportunities (GenericAll, WriteDacl, WriteOwner, etc.).`,
	Example: `  stingad find-acls
  stingad -v find-acls`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.FindVulnerableACLs(); err != nil {
			output.PrintError("ACL analysis failed: %v", err)
			os.Exit(1)
		}
	},
}

var myRightsCmd = &cobra.Command{
	Use:   "my-rights",
	Short: "Show what objects the current user can modify",
	Long: `Analyze AD permissions to show what objects the current user (and groups)
can modify.`,
	Example: `  stingad my-rights
  stingad -v my-rights`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.FindMyRights(); err != nil {
			output.PrintError("Rights analysis failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumSPNsCmd = &cobra.Command{
	Use:   "enum-spns",
	Short: "Enumerate all Service Principal Names in the domain",
	Long:  `Scan and enumerate all SPNs registered in AD.`,
	Example: `  stingad enum-spns
  stingad -v enum-spns`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateSPNs(); err != nil {
			output.PrintError("SPN enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var lapsAuditCmd = &cobra.Command{
	Use:   "laps-audit",
	Short: "Audit LAPS deployment and security",
	Long:  `Audit LAPS coverage, expired passwords, and read permissions.`,
	Example: `  stingad laps-audit
  stingad -v laps-audit`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.AuditLAPS(); err != nil {
			output.PrintError("LAPS audit failed: %v", err)
			os.Exit(1)
		}
	},
}

var enumServiceAccountsCmd = &cobra.Command{
	Use:   "enum-service-accounts",
	Short: "Enumerate and analyze service accounts",
	Long: `Identify service accounts (users with SPNs, gMSA, sMSA) and categorize
them by privilege level.`,
	Example: `  stingad enum-service-accounts
  stingad -v enum-service-accounts`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.EnumerateServiceAccounts(); err != nil {
			output.PrintError("Service account enumeration failed: %v", err)
			os.Exit(1)
		}
	},
}

var checkQuotaCmd = &cobra.Command{
	Use:   "check-quota",
	Short: "Check ms-DS-MachineAccountQuota setting",
	Long: `Analyze the ms-DS-MachineAccountQuota setting and identify users who
have already created computers.`,
	Example: `  stingad check-quota
  stingad -v check-quota`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.CheckMachineAccountQuota(); err != nil {
			output.PrintError("Quota check failed: %v", err)
			os.Exit(1)
		}
	},
}

var myQuotaCmd = &cobra.Command{
	Use:   "my-quota",
	Short: "Check how many computers the current user can add",
	Long:  `Check the current user's effective machine account quota and consumption.`,
	Example: `  stingad my-quota
  stingad -v my-quota`,
	Run: func(cmd *cobra.Command, args []string) {
		if err := ldap.CheckCurrentUserQuota(); err != nil {
			output.PrintError("Quota check failed: %v", err)
			os.Exit(1)
		}
	},
}

func init() {
	findSharesCmd.Flags().String("target", "", "Target computer (optional, scans all if empty)")
	lapsCmd.Flags().String("target", "", "Target computer (optional, scans all if empty)")
	smbSigningCmd.Flags().String("target", "", "Target computer (optional, scans all if empty)")
	enumSessionsCmd.Flags().String("target", "", "Target computer (optional, scans all if empty)")
	// Named "filter-user" (not "user") to avoid shadowing the global --user/-u
	// persistent flag, which unbinds -u for this subcommand.
	enumSessionsCmd.Flags().String("filter-user", "", "Filter sessions by username")
	dumpGMSACmd.Flags().String("target", "", "Target gMSA account (optional, dumps all if empty)")

	rootCmd.AddCommand(assignGroup(groupRecon,
		domainInfoCmd,
		passwordPolicyCmd,
		delegationCmd,
		psoCmd,
		enumDCsCmd,
		enumUsersCmd,
		enumComputersCmd,
		domainTrustsCmd,
		enumGPOCmd,
		findSharesCmd,
		lapsCmd,
		dumpGMSACmd,
		smbSigningCmd,
		checkLDAPSigningCmd,
		certTemplatesCmd,
		enumSessionsCmd,
		findPasswordsCmd,
		adminSDHolderCmd,
		findEmptyPasswordsCmd,
		findACLsCmd,
		myRightsCmd,
		enumSPNsCmd,
		lapsAuditCmd,
		enumServiceAccountsCmd,
		checkQuotaCmd,
		myQuotaCmd,
	)...)
}
