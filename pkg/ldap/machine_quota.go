package ldap

import (
	"fmt"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// MachineQuotaInfo represents machine account quota information
type MachineQuotaInfo struct {
	Quota              int
	AllowsUserCreation bool
	CreatedComputers   map[string][]string // SID -> list of computer names
}

// ComputerCreator represents a user who created computers
type ComputerCreator struct {
	SID            string
	Username       string
	ComputersOwned []string
	Count          int
}

// CheckMachineAccountQuota checks the ms-DS-MachineAccountQuota setting
func CheckMachineAccountQuota() error {
	output.PrintHeader("Machine Account Quota Analysis")
	output.PrintInfo("Checking ms-DS-MachineAccountQuota setting...")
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

	// Query domain object for ms-DS-MachineAccountQuota
	filter := "(objectClass=domain)"
	attributes := []string{
		"ms-DS-MachineAccountQuota",
		"distinguishedName",
		"name",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query domain object: %w", err)
	}

	if len(result.Entries) == 0 {
		return fmt.Errorf("domain object not found")
	}

	domainEntry := result.Entries[0]
	quotaStr := domainEntry.GetAttributeValue("ms-DS-MachineAccountQuota")
	domainName := domainEntry.GetAttributeValue("name")

	var quota int
	if quotaStr != "" {
		fmt.Sscanf(quotaStr, "%d", &quota)
	} else {
		// If not set, default is 10 in Windows 2000+
		quota = 10
		output.PrintVerbose("Quota not explicitly set, using default value")
	}

	output.PrintInfo("Domain: %s", domainName)
	output.Print("")

	// Display quota value with security assessment
	displayQuotaAnalysis(quota)

	// Find computers created by users
	output.Print("")
	output.PrintInfo("Analyzing computer account ownership...")
	creators, err := findComputerCreators(ctx)
	if err != nil {
		output.PrintVerbose("Failed to analyze computer creators: %v", err)
	} else {
		displayComputerCreators(creators, quota)
	}

	return nil
}

// displayQuotaAnalysis displays the quota value and security implications
func displayQuotaAnalysis(quota int) {
	output.PrintInfo("═══════════════════════════════════════════════════════════")
	output.PrintInfo("ms-DS-MachineAccountQuota: %d", quota)
	output.PrintInfo("═══════════════════════════════════════════════════════════")
	output.Print("")

	if quota == 0 {
		output.PrintSuccess("✓ SECURE: Regular users CANNOT add computer accounts")
		output.PrintInfo("  Only privileged users (Domain Admins, Account Operators) can add computers")
		output.Print("")
		output.PrintInfo("This is the most secure configuration.")
	} else if quota > 0 && quota <= 10 {
		output.PrintWarning("⚠ MODERATE RISK: Users can add up to %d computer account(s)", quota)
		output.Print("")
		output.PrintWarning("Security Implications:")
		output.PrintInfo("  • Any authenticated user can add %d computer(s)", quota)
		output.PrintInfo("  • Useful for RBCD attacks (Resource-Based Constrained Delegation)")
		output.PrintInfo("  • Can be used for NTLM relay attacks")
		output.PrintInfo("  • May allow privilege escalation")
		output.Print("")
		output.PrintWarning("Attack Opportunities:")
		output.PrintInfo("  1. Add computer account for RBCD attack:")
		output.PrintInfo("     → stingad add-machine --name ATTACKER$ --machine-password P@ss123")
		output.PrintInfo("  2. Configure RBCD on target:")
		output.PrintInfo("     → stingad rbcd-set --target DC01$ --controlled ATTACKER$")
		output.PrintInfo("  3. Use for NTLM relay attacks (ntlmrelayx.py --add-computer)")
	} else {
		output.PrintError("🔥 HIGH RISK: Users can add up to %d computer account(s)!", quota)
		output.Print("")
		output.PrintError("This is an unusually high quota and may indicate misconfiguration!")
		output.Print("")
		output.PrintWarning("Security Implications:")
		output.PrintInfo("  • Any authenticated user can add %d computers", quota)
		output.PrintInfo("  • Significantly increases attack surface")
		output.PrintInfo("  • Useful for various attacks (RBCD, relay, etc.)")
		output.Print("")
		output.PrintWarning("Attack Opportunities:")
		output.PrintInfo("  • Add multiple computer accounts for persistence")
		output.PrintInfo("  • Use for RBCD attacks on multiple targets")
		output.PrintInfo("  • Relay attacks with automatic computer creation")
	}

	// Recommendations
	output.Print("")
	output.PrintWarning("Recommendations:")
	if quota > 0 {
		output.PrintInfo("  1. Set quota to 0 to prevent regular users from adding computers:")
		output.PrintInfo("     Set-ADDomain -Identity \"DC=domain,DC=com\" -Replace @{\"ms-DS-MachineAccountQuota\"=\"0\"}")
		output.PrintInfo("  2. Monitor for unauthorized computer account creation")
		output.PrintInfo("  3. Regularly audit computer accounts and remove unused ones")
		output.PrintInfo("  4. Use GPO to restrict computer creation to specific OUs")
	} else {
		output.PrintInfo("  • Current setting is secure")
		output.PrintInfo("  • Ensure only authorized users can add computers")
		output.PrintInfo("  • Regularly audit computer accounts")
	}
}

// findComputerCreators finds users who created computer accounts
func findComputerCreators(ctx *auth.Context) ([]*ComputerCreator, error) {
	// Search for all computers with creator SID
	filter := "(objectCategory=computer)"
	attributes := []string{
		"sAMAccountName",
		"ms-DS-CreatorSID",
		"whenCreated",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return nil, err
	}

	// Map SID to computers
	creatorMap := make(map[string][]string)

	for _, entry := range result.Entries {
		computerName := entry.GetAttributeValue("sAMAccountName")
		creatorSIDBytes := entry.GetRawAttributeValue("ms-DS-CreatorSID")

		if len(creatorSIDBytes) > 0 {
			creatorSID, err := parseSID(creatorSIDBytes)
			if err == nil {
				creatorMap[creatorSID] = append(creatorMap[creatorSID], computerName)
			}
		}
	}

	// Convert to slice and resolve SIDs
	var creators []*ComputerCreator
	for sid, computers := range creatorMap {
		// Skip well-known SIDs and system accounts
		if strings.HasPrefix(sid, "S-1-5-18") || // SYSTEM
			strings.HasPrefix(sid, "S-1-5-19") || // LOCAL SERVICE
			strings.HasPrefix(sid, "S-1-5-20") { // NETWORK SERVICE
			continue
		}

		username := ResolveSID(sid, ctx)

		// Skip if it's a privileged account (expected to create computers)
		if isPrivilegedPrincipal(username) {
			continue
		}

		creator := &ComputerCreator{
			SID:            sid,
			Username:       username,
			ComputersOwned: computers,
			Count:          len(computers),
		}
		creators = append(creators, creator)
	}

	return creators, nil
}

// displayComputerCreators displays users who created computers
func displayComputerCreators(creators []*ComputerCreator, quota int) {
	if len(creators) == 0 {
		output.PrintSuccess("✓ No non-privileged users have created computer accounts")
		return
	}

	output.Print("")
	output.PrintWarning("═══════════════════════════════════════════════════════════")
	output.PrintWarning("Non-Privileged Users Who Created Computers:")
	output.PrintWarning("═══════════════════════════════════════════════════════════")
	output.Print("")

	for _, creator := range creators {
		// Check if user exceeded quota
		exceededQuota := quota > 0 && creator.Count > quota

		if exceededQuota {
			output.PrintError("[!] %s - %d computer(s) (EXCEEDED QUOTA!)", creator.Username, creator.Count)
		} else {
			output.PrintWarning("[*] %s - %d computer(s)", creator.Username, creator.Count)
		}

		output.PrintVerbose("    SID: %s", creator.SID)

		if output.IsVerboseMode() {
			output.PrintVerbose("    Computers:")
			for i, computer := range creator.ComputersOwned {
				if i < 10 {
					output.PrintVerbose("      - %s", computer)
				}
			}
			if len(creator.ComputersOwned) > 10 {
				output.PrintVerbose("      ... and %d more", len(creator.ComputersOwned)-10)
			}
		}

		output.Print("")
	}

	output.PrintWarning("Security Concerns:")
	output.PrintInfo("  • These users have added computers using their quota")
	output.PrintInfo("  • Computers may be used for RBCD or other attacks")
	output.PrintInfo("  • Monitor these accounts for suspicious activity")
	output.PrintInfo("  • Investigate if computers are legitimate or malicious")
	output.Print("")
	output.PrintInfo("Investigation Steps:")
	output.PrintInfo("  1. Check when computers were created (whenCreated attribute)")
	output.PrintInfo("  2. Verify computers are legitimate (contact user)")
	output.PrintInfo("  3. Check computer activity (last logon, services running)")
	output.PrintInfo("  4. Remove unauthorized computers")
	output.PrintInfo("  5. Consider setting quota to 0")
}

// CheckCurrentUserQuota checks how many machines the current user can still add
func CheckCurrentUserQuota() error {
	output.PrintHeader("My Machine Account Quota")
	output.PrintInfo("Checking how many computers YOU can add...")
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

	// Get domain quota
	filter := "(objectClass=domain)"
	attributes := []string{"ms-DS-MachineAccountQuota"}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query domain quota: %w", err)
	}

	var quota int
	if len(result.Entries) > 0 {
		quotaStr := result.Entries[0].GetAttributeValue("ms-DS-MachineAccountQuota")
		if quotaStr != "" {
			fmt.Sscanf(quotaStr, "%d", &quota)
		} else {
			quota = 10
		}
	}

	output.PrintInfo("Current User: %s", ctx.Username)
	output.PrintInfo("Domain Quota: %d", quota)
	output.Print("")

	if quota == 0 {
		output.PrintWarning("You CANNOT add computer accounts (quota is 0)")
		output.PrintInfo("Only privileged users can add computers")
		return nil
	}

	// Get current user's SID
	userFilter := fmt.Sprintf("(sAMAccountName=%s)", ctx.Username)
	userAttrs := []string{"objectSid"}

	userResult, err := ctx.Search(userFilter, userAttrs, ctx.BaseDN)
	if err != nil || len(userResult.Entries) == 0 {
		return fmt.Errorf("failed to get current user SID")
	}

	currentUserSIDBytes := userResult.Entries[0].GetRawAttributeValue("objectSid")
	currentUserSID, err := parseSID(currentUserSIDBytes)
	if err != nil {
		return fmt.Errorf("failed to parse user SID: %w", err)
	}

	// Find computers created by current user
	compFilter := fmt.Sprintf("(objectCategory=computer)")
	compAttrs := []string{"sAMAccountName", "ms-DS-CreatorSID"}

	compResult, err := ctx.Search(compFilter, compAttrs, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query computers: %w", err)
	}

	var ownedComputers []string
	for _, entry := range compResult.Entries {
		creatorSIDBytes := entry.GetRawAttributeValue("ms-DS-CreatorSID")
		if len(creatorSIDBytes) > 0 {
			creatorSID, err := parseSID(creatorSIDBytes)
			if err == nil && creatorSID == currentUserSID {
				computerName := entry.GetAttributeValue("sAMAccountName")
				ownedComputers = append(ownedComputers, computerName)
			}
		}
	}

	used := len(ownedComputers)
	remaining := quota - used

	output.PrintInfo("Computers you created: %d", used)
	if used > 0 && output.IsVerboseMode() {
		for _, comp := range ownedComputers {
			output.PrintVerbose("  - %s", comp)
		}
	}
	output.Print("")

	if remaining > 0 {
		output.PrintSuccess("✓ You can add %d more computer account(s)", remaining)
		output.Print("")
		output.PrintInfo("To add a computer account:")
		output.PrintInfo("  stingad add-machine --name MYPC$ --machine-password P@ssw0rd123")
		output.Print("")
		output.PrintWarning("Attack Opportunities:")
		output.PrintInfo("  • Add computer for RBCD attack")
		output.PrintInfo("  • Use with NTLM relay attacks")
		output.PrintInfo("  • Create computer for coercion attacks")
	} else if remaining == 0 {
		output.PrintWarning("⚠ You have used all %d of your computer quota", quota)
		output.PrintInfo("Cannot add more computers unless you delete existing ones")
	} else {
		output.PrintError("🔥 You have EXCEEDED your quota by %d!", -remaining)
		output.PrintWarning("This should not be possible - possible misconfiguration")
	}

	return nil
}
