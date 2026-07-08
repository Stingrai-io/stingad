package ldap

import (
	"fmt"
	"strings"
	"time"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// ServiceAccount represents a service account
type ServiceAccount struct {
	Username             string
	DN                   string
	AccountType          string // User, gMSA, sMSA
	SPNs                 []string
	Description          string
	PasswordLastSet      string
	PasswordNeverExpires bool
	Enabled              bool
	AdminCount           bool
	MemberOf             []string
	DangerousGroups      []string
}

// EnumerateServiceAccounts enumerates all service accounts in the domain
func EnumerateServiceAccounts() error {
	output.PrintHeader("Service Account Enumeration")
	output.PrintInfo("Identifying service accounts and analyzing security posture...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return fmt.Errorf("failed to connect to LDAP: %w", err)
		}
	}

	var allServiceAccounts []*ServiceAccount

	// 1. Find user accounts with SPNs
	output.PrintInfo("Scanning for user accounts with SPNs...")
	userSPNs, err := findUserServiceAccounts(ctx)
	if err != nil {
		output.PrintVerbose("Failed to query user SPNs: %v", err)
	} else {
		allServiceAccounts = append(allServiceAccounts, userSPNs...)
		output.PrintSuccess("  Found %d user account(s) with SPNs", len(userSPNs))
	}

	// 2. Find Group Managed Service Accounts (gMSA)
	output.PrintInfo("Scanning for Group Managed Service Accounts (gMSA)...")
	gmsas, err := findGMSAs(ctx)
	if err != nil {
		output.PrintVerbose("Failed to query gMSAs: %v", err)
	} else {
		allServiceAccounts = append(allServiceAccounts, gmsas...)
		output.PrintSuccess("  Found %d gMSA(s)", len(gmsas))
	}

	// 3. Find Standalone Managed Service Accounts (sMSA)
	output.PrintInfo("Scanning for Standalone Managed Service Accounts (sMSA)...")
	smsas, err := findSMSAs(ctx)
	if err != nil {
		output.PrintVerbose("Failed to query sMSAs: %v", err)
	} else {
		allServiceAccounts = append(allServiceAccounts, smsas...)
		output.PrintSuccess("  Found %d sMSA(s)", len(smsas))
	}

	output.Print("")

	if len(allServiceAccounts) == 0 {
		output.PrintWarning("No service accounts found")
		return nil
	}

	output.PrintSuccess("Total service accounts found: %d", len(allServiceAccounts))
	output.Print("")

	// Display results
	displayServiceAccounts(allServiceAccounts)

	return nil
}

// findUserServiceAccounts finds user accounts with SPNs
func findUserServiceAccounts(ctx *auth.Context) ([]*ServiceAccount, error) {
	filter := "(&(objectClass=user)(objectCategory=person)(servicePrincipalName=*))"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"servicePrincipalName",
		"description",
		"pwdLastSet",
		"userAccountControl",
		"adminCount",
		"memberOf",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return nil, err
	}

	var accounts []*ServiceAccount
	for _, entry := range result.Entries {
		account := parseServiceAccount(entry, "User")
		accounts = append(accounts, account)
	}

	return accounts, nil
}

// findGMSAs finds Group Managed Service Accounts
func findGMSAs(ctx *auth.Context) ([]*ServiceAccount, error) {
	filter := "(objectClass=msDS-GroupManagedServiceAccount)"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"servicePrincipalName",
		"description",
		"pwdLastSet",
		"userAccountControl",
		"adminCount",
		"memberOf",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return nil, err
	}

	var accounts []*ServiceAccount
	for _, entry := range result.Entries {
		account := parseServiceAccount(entry, "gMSA")
		accounts = append(accounts, account)
	}

	return accounts, nil
}

// findSMSAs finds Standalone Managed Service Accounts
func findSMSAs(ctx *auth.Context) ([]*ServiceAccount, error) {
	filter := "(objectClass=msDS-ManagedServiceAccount)"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"servicePrincipalName",
		"description",
		"pwdLastSet",
		"userAccountControl",
		"adminCount",
		"memberOf",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return nil, err
	}

	var accounts []*ServiceAccount
	for _, entry := range result.Entries {
		account := parseServiceAccount(entry, "sMSA")
		accounts = append(accounts, account)
	}

	return accounts, nil
}

// parseServiceAccount parses a service account entry
func parseServiceAccount(entry interface{}, accountType string) *ServiceAccount {
	e, ok := entry.(interface {
		GetAttributeValue(string) string
		GetAttributeValues(string) []string
	})
	if !ok {
		return &ServiceAccount{Username: "Unknown"}
	}

	account := &ServiceAccount{
		Username:    e.GetAttributeValue("sAMAccountName"),
		DN:          e.GetAttributeValue("distinguishedName"),
		AccountType: accountType,
		SPNs:        e.GetAttributeValues("servicePrincipalName"),
		Description: e.GetAttributeValue("description"),
		MemberOf:    e.GetAttributeValues("memberOf"),
	}

	// Parse pwdLastSet
	pwdLastSet := e.GetAttributeValue("pwdLastSet")
	account.PasswordLastSet = parseWindowsTime(pwdLastSet)

	// Parse userAccountControl
	uacStr := e.GetAttributeValue("userAccountControl")
	if uacStr != "" {
		var uac int
		fmt.Sscanf(uacStr, "%d", &uac)

		// Check if account is enabled (NOT disabled)
		account.Enabled = (uac & 0x0002) == 0

		// Check if password never expires
		account.PasswordNeverExpires = (uac & 0x10000) != 0
	}

	// Check if protected by AdminSDHolder
	adminCount := e.GetAttributeValue("adminCount")
	account.AdminCount = (adminCount == "1")

	// Check for dangerous group memberships
	account.DangerousGroups = findDangerousGroupMemberships(account.MemberOf)

	return account
}

// findDangerousGroupMemberships finds privileged group memberships
func findDangerousGroupMemberships(memberOf []string) []string {
	dangerousGroups := []string{
		"Domain Admins",
		"Enterprise Admins",
		"Schema Admins",
		"Administrators",
		"Account Operators",
		"Backup Operators",
		"Server Operators",
		"Print Operators",
	}

	var found []string
	for _, group := range memberOf {
		// Extract CN from DN
		for _, dangerous := range dangerousGroups {
			if strings.Contains(strings.ToLower(group), strings.ToLower(dangerous)) {
				// Extract just the group name
				parts := strings.Split(group, ",")
				if len(parts) > 0 {
					groupName := strings.TrimPrefix(parts[0], "CN=")
					found = append(found, groupName)
				}
				break
			}
		}
	}

	return found
}

// parseWindowsTime parses Windows filetime
func parseWindowsTime(timeStr string) string {
	if timeStr == "" || timeStr == "0" {
		return "Never"
	}

	const ticksPerSecond = 10000000
	const epochDiff = 116444736000000000

	var ticks int64
	if _, err := fmt.Sscanf(timeStr, "%d", &ticks); err == nil && ticks > 0 {
		unixTime := (ticks - epochDiff) / ticksPerSecond
		t := time.Unix(unixTime, 0)
		return t.Format("2006-01-02 15:04:05")
	}

	return "Unknown"
}

// displayServiceAccounts displays service accounts with security analysis
func displayServiceAccounts(accounts []*ServiceAccount) {
	// Categorize accounts
	var privilegedAccounts []*ServiceAccount
	var regularAccounts []*ServiceAccount
	var disabledAccounts []*ServiceAccount

	for _, account := range accounts {
		if !account.Enabled {
			disabledAccounts = append(disabledAccounts, account)
		} else if account.AdminCount || len(account.DangerousGroups) > 0 {
			privilegedAccounts = append(privilegedAccounts, account)
		} else {
			regularAccounts = append(regularAccounts, account)
		}
	}

	// Display privileged service accounts (HIGH RISK)
	if len(privilegedAccounts) > 0 {
		output.PrintError("═══ PRIVILEGED Service Accounts (%d) ═══", len(privilegedAccounts))
		output.PrintWarning("These are HIGH VALUE TARGETS!")
		output.Print("")

		for _, account := range privilegedAccounts {
			displayServiceAccount(account, true)
		}
	}

	// Display regular service accounts
	if len(regularAccounts) > 0 {
		output.PrintInfo("═══ Regular Service Accounts (%d) ═══", len(regularAccounts))
		output.Print("")

		for _, account := range regularAccounts {
			displayServiceAccount(account, false)
		}
	}

	// Display disabled accounts in verbose mode
	if output.IsVerboseMode() && len(disabledAccounts) > 0 {
		output.PrintWarning("═══ Disabled Service Accounts (%d) ═══", len(disabledAccounts))
		output.Print("")

		for _, account := range disabledAccounts {
			output.Print("[−] %s (%s) - DISABLED", account.Username, account.AccountType)
		}
		output.Print("")
	}

	// Summary
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total Service Accounts:   %d", len(accounts))
	output.Print("  Regular Accounts:         %d", len(regularAccounts))
	if len(privilegedAccounts) > 0 {
		output.PrintError("  Privileged Accounts:      %d  ← HIGH VALUE TARGETS!", len(privilegedAccounts))
	} else {
		output.PrintSuccess("  Privileged Accounts:      %d", len(privilegedAccounts))
	}
	output.Print("  Disabled Accounts:        %d", len(disabledAccounts))
	output.Print("")

	output.PrintWarning("Attack Opportunities:")
	output.PrintInfo("  • Kerberoast service accounts with weak passwords")
	output.PrintInfo("    → stingad kerberoast")
	if len(privilegedAccounts) > 0 {
		output.PrintInfo("  • Target privileged service accounts first")
		output.PrintInfo("  • Cracked passwords may provide admin access")
	}
	output.PrintInfo("  • Check for password reuse across service accounts")
}

// displayServiceAccount displays a single service account
func displayServiceAccount(account *ServiceAccount, isPrivileged bool) {
	icon := "[+]"
	if isPrivileged {
		icon = "[!]"
	}

	output.PrintInfo("%s %s (%s)", icon, account.Username, account.AccountType)

	if account.Description != "" {
		output.PrintVerbose("    Description: %s", account.Description)
	}

	if isPrivileged {
		if account.AdminCount {
			output.PrintError("    🔥 Protected by AdminSDHolder (High Privilege)")
		}
		if len(account.DangerousGroups) > 0 {
			output.PrintError("    🔥 Member of privileged groups:")
			for _, group := range account.DangerousGroups {
				output.PrintError("       - %s", group)
			}
		}
	}

	if account.PasswordNeverExpires {
		output.PrintWarning("    ⚠ Password Never Expires")
	}

	if account.PasswordLastSet != "" && account.PasswordLastSet != "Never" {
		output.PrintVerbose("    Password Last Set: %s", account.PasswordLastSet)
	}

	if len(account.SPNs) > 0 && output.IsVerboseMode() {
		output.PrintVerbose("    SPNs (%d):", len(account.SPNs))
		for i, spn := range account.SPNs {
			if i < 5 || output.IsVerboseMode() {
				output.PrintVerbose("      - %s", spn)
			}
		}
		if len(account.SPNs) > 5 && !output.IsVerboseMode() {
			output.PrintVerbose("      ... and %d more", len(account.SPNs)-5)
		}
	}

	output.Print("")
}
