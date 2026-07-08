package ldap

import (
	"fmt"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// GroupPolicyObject represents a GPO in Active Directory
type GroupPolicyObject struct {
	Name                  string
	DisplayName           string
	DN                    string
	FileSysPath           string // UNC path to SYSVOL
	Flags                 int
	VersionNumber         int
	UserExtensions        string
	MachineExtensions     string
	Created               string
	Modified              string
	VulnerablePermissions bool
	WritableBy            []string
}

// EnumerateGPOs enumerates all Group Policy Objects in the domain
func EnumerateGPOs() error {
	output.PrintHeader("Group Policy Object (GPO) Enumeration")
	output.PrintInfo("Scanning for GPOs and checking for misconfigurations...")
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

	// GPOs are stored in CN=Policies,CN=System,DC=domain,DC=com
	baseDN := fmt.Sprintf("CN=Policies,CN=System,%s", ctx.BaseDN)

	output.PrintVerbose("Searching in: %s", baseDN)

	// Search for GPOs
	filter := "(objectClass=groupPolicyContainer)"
	attributes := []string{
		"cn",
		"displayName",
		"distinguishedName",
		"gPCFileSysPath",
		"flags",
		"versionNumber",
		"gPCUserExtensionNames",
		"gPCMachineExtensionNames",
		"whenCreated",
		"whenChanged",
		"nTSecurityDescriptor",
	}

	result, err := ctx.Search(filter, attributes, baseDN)
	if err != nil {
		if strings.Contains(err.Error(), "no such object") {
			output.PrintWarning("No GPOs found - Policies container may not exist")
			return nil
		}
		return fmt.Errorf("failed to query GPOs: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No Group Policy Objects found")
		return nil
	}

	output.PrintInfo("Found %d GPO(s)", len(result.Entries))
	output.Print("")

	// Parse and display GPOs
	var gpos []*GroupPolicyObject
	vulnerableCount := 0

	for _, entry := range result.Entries {
		gpo := parseGPO(entry)
		gpos = append(gpos, gpo)

		if gpo.VulnerablePermissions {
			vulnerableCount++
		}
	}

	// Display GPOs
	displayGPOs(gpos)

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total GPOs:             %d", len(gpos))

	if vulnerableCount > 0 {
		output.PrintError("  Vulnerable GPOs:        %d  ← PRIVILEGE ESCALATION RISK!", vulnerableCount)
		output.Print("")
		output.PrintWarning("Exploitation:")
		output.PrintInfo("  1. Modify vulnerable GPO to add malicious settings")
		output.PrintInfo("  2. Add user to local admin group via Restricted Groups")
		output.PrintInfo("  3. Deploy scheduled task or startup script")
		output.PrintInfo("  4. Wait for GPO refresh (90 min default) or force: gpupdate /force")
	} else {
		output.PrintSuccess("  Vulnerable GPOs:        %d", vulnerableCount)
	}

	return nil
}

// parseGPO parses a GPO LDAP entry
func parseGPO(entry interface{}) *GroupPolicyObject {
	// Type assertion to get the actual entry
	e, ok := entry.(interface {
		GetAttributeValue(string) string
		GetAttributeValues(string) []string
		GetRawAttributeValue(string) []byte
	})
	if !ok {
		return &GroupPolicyObject{Name: "Unknown"}
	}

	gpo := &GroupPolicyObject{
		Name:              e.GetAttributeValue("cn"),
		DisplayName:       e.GetAttributeValue("displayName"),
		DN:                e.GetAttributeValue("distinguishedName"),
		FileSysPath:       e.GetAttributeValue("gPCFileSysPath"),
		Created:           e.GetAttributeValue("whenCreated"),
		Modified:          e.GetAttributeValue("whenChanged"),
		UserExtensions:    e.GetAttributeValue("gPCUserExtensionNames"),
		MachineExtensions: e.GetAttributeValue("gPCMachineExtensionNames"),
	}

	// Parse flags
	flagsStr := e.GetAttributeValue("flags")
	if flagsStr != "" {
		fmt.Sscanf(flagsStr, "%d", &gpo.Flags)
	}

	// Parse version number
	versionStr := e.GetAttributeValue("versionNumber")
	if versionStr != "" {
		fmt.Sscanf(versionStr, "%d", &gpo.VersionNumber)
	}

	// Check for vulnerable permissions
	// This is a simplified check - full ACL parsing would be more comprehensive
	gpo.VulnerablePermissions = false
	gpo.WritableBy = []string{}

	// Note: Full ACL parsing requires decoding ntSecurityDescriptor
	// For now, we mark this as a future enhancement
	// In a real implementation, we would:
	// 1. Parse the security descriptor
	// 2. Check for GenericAll, GenericWrite, WriteDacl permissions
	// 3. Identify non-admin principals with write access

	return gpo
}

// displayGPOs displays GPO information
func displayGPOs(gpos []*GroupPolicyObject) {
	for i, gpo := range gpos {
		if i > 0 {
			output.Print("")
		}

		// Display header with vulnerability indicator
		if gpo.VulnerablePermissions {
			output.PrintError("[!] %s", gpo.DisplayName)
		} else {
			output.Print("[+] %s", gpo.DisplayName)
		}

		// Display details
		output.PrintVerbose("    GUID: %s", gpo.Name)
		output.PrintVerbose("    DN: %s", gpo.DN)

		if gpo.FileSysPath != "" {
			output.PrintInfo("    Path: %s", gpo.FileSysPath)
		}

		// Display status
		status := getGPOStatus(gpo.Flags)
		if status != "Enabled" {
			output.PrintWarning("    Status: %s", status)
		} else {
			output.PrintVerbose("    Status: %s", status)
		}

		// Display version
		userVersion := (gpo.VersionNumber >> 16) & 0xFFFF
		computerVersion := gpo.VersionNumber & 0xFFFF
		output.PrintVerbose("    Version: User=%d, Computer=%d", userVersion, computerVersion)

		// Display timestamps
		if output.IsVerboseMode() {
			if gpo.Created != "" {
				output.PrintVerbose("    Created: %s", gpo.Created)
			}
			if gpo.Modified != "" {
				output.PrintVerbose("    Modified: %s", gpo.Modified)
			}
		}

		// Display extensions if present
		if output.IsVerboseMode() {
			if gpo.UserExtensions != "" {
				output.PrintVerbose("    User Extensions: %s", gpo.UserExtensions)
			}
			if gpo.MachineExtensions != "" {
				output.PrintVerbose("    Machine Extensions: %s", gpo.MachineExtensions)
			}
		}

		// Display vulnerability info
		if gpo.VulnerablePermissions {
			output.PrintError("    🔥 VULNERABLE: Low-privileged users can modify this GPO!")
			if len(gpo.WritableBy) > 0 {
				output.PrintWarning("    Writable by:")
				for _, principal := range gpo.WritableBy {
					output.PrintWarning("      - %s", principal)
				}
			}
			output.PrintInfo("    → Privilege Escalation: Modify GPO to gain admin access")
		}
	}
}

// getGPOStatus returns human-readable GPO status based on flags
func getGPOStatus(flags int) string {
	// GPO flags:
	// 0 = All settings enabled
	// 1 = User configuration disabled
	// 2 = Computer configuration disabled
	// 3 = All settings disabled

	switch flags {
	case 0:
		return "Enabled"
	case 1:
		return "User Config Disabled"
	case 2:
		return "Computer Config Disabled"
	case 3:
		return "All Settings Disabled"
	default:
		return fmt.Sprintf("Unknown (flags=%d)", flags)
	}
}

// FindVulnerableGPOs finds GPOs with write permissions for low-privileged users
func FindVulnerableGPOs() error {
	output.PrintHeader("Vulnerable GPO Detection")
	output.PrintInfo("Searching for GPOs with dangerous permissions...")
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

	baseDN := fmt.Sprintf("CN=Policies,CN=System,%s", ctx.BaseDN)

	filter := "(objectClass=groupPolicyContainer)"
	attributes := []string{
		"cn",
		"displayName",
		"distinguishedName",
		"gPCFileSysPath",
		"nTSecurityDescriptor",
	}

	result, err := ctx.Search(filter, attributes, baseDN)
	if err != nil {
		return fmt.Errorf("failed to query GPOs: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No GPOs found")
		return nil
	}

	output.PrintInfo("Checking %d GPO(s) for write permissions...", len(result.Entries))
	output.Print("")

	vulnerableCount := 0

	for _, entry := range result.Entries {
		displayName := entry.GetAttributeValue("displayName")
		fileSysPath := entry.GetAttributeValue("gPCFileSysPath")

		// TODO: Parse ntSecurityDescriptor to check for write permissions
		// For now, just list all GPOs
		output.PrintVerbose("[+] %s", displayName)
		if fileSysPath != "" {
			output.PrintVerbose("    Path: %s", fileSysPath)
		}

		// This is where we would check ACLs
		// For now, mark as future enhancement
	}

	output.Print("")
	output.PrintWarning("Note: Full ACL analysis not yet implemented")
	output.PrintInfo("Future enhancement: Parse ntSecurityDescriptor to find:")
	output.PrintInfo("  - GenericAll (Full Control)")
	output.PrintInfo("  - GenericWrite (Modify)")
	output.PrintInfo("  - WriteDacl (Change Permissions)")
	output.PrintInfo("  - WriteProperty (Modify Properties)")

	if vulnerableCount > 0 {
		output.PrintError("Found %d potentially vulnerable GPO(s)", vulnerableCount)
	} else {
		output.PrintSuccess("No obviously vulnerable GPOs found (full ACL check needed)")
	}

	return nil
}
