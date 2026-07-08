package ldap

import (
	"fmt"
	"strings"
	"time"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// LAPSAuditResult represents LAPS audit findings
type LAPSAuditResult struct {
	TotalComputers       int
	LAPSEnabled          int
	LAPSDisabled         int
	LAPSExpired          int
	ComputersWithLAPS    []ComputerLAPS
	ComputersWithoutLAPS []ComputerLAPS
}

// ComputerLAPS represents a computer's LAPS status
type ComputerLAPS struct {
	Name            string
	DN              string
	HasLAPS         bool
	PasswordExpiry  string
	OperatingSystem string
}

// AuditLAPS performs a comprehensive LAPS security audit
func AuditLAPS() error {
	output.PrintHeader("LAPS Security Audit")
	output.PrintInfo("Auditing Local Administrator Password Solution deployment...")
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

	// Search for all computers
	filter := "(objectCategory=computer)"
	attributes := []string{
		"sAMAccountName",
		"dNSHostName",
		"distinguishedName",
		"operatingSystem",
		"ms-Mcs-AdmPwd",
		"ms-Mcs-AdmPwdExpirationTime",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query computers: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No computers found in domain")
		return nil
	}

	output.PrintInfo("Found %d computer(s) in domain", len(result.Entries))
	output.Print("")

	// Analyze LAPS deployment
	audit := &LAPSAuditResult{
		TotalComputers: len(result.Entries),
	}

	for _, entry := range result.Entries {
		name := entry.GetAttributeValue("sAMAccountName")
		dn := entry.GetAttributeValue("distinguishedName")
		os := entry.GetAttributeValue("operatingSystem")
		lapsPassword := entry.GetAttributeValue("ms-Mcs-AdmPwd")
		lapsExpiry := entry.GetAttributeValue("ms-Mcs-AdmPwdExpirationTime")

		computer := ComputerLAPS{
			Name:            strings.TrimSuffix(name, "$"),
			DN:              dn,
			OperatingSystem: os,
			PasswordExpiry:  lapsExpiry,
		}

		if lapsPassword != "" || lapsExpiry != "" {
			computer.HasLAPS = true
			audit.LAPSEnabled++
			audit.ComputersWithLAPS = append(audit.ComputersWithLAPS, computer)

			// Check if password is expired
			if lapsExpiry != "" {
				if isLAPSExpired(lapsExpiry) {
					audit.LAPSExpired++
				}
			}
		} else {
			computer.HasLAPS = false
			audit.LAPSDisabled++
			audit.ComputersWithoutLAPS = append(audit.ComputersWithoutLAPS, computer)
		}
	}

	// Display results
	displayLAPSAudit(audit)

	// Check LAPS permissions
	output.Print("")
	output.PrintInfo("Checking LAPS password read permissions...")
	if err := checkLAPSPermissions(ctx); err != nil {
		output.PrintVerbose("Permission check failed: %v", err)
	}

	return nil
}

// displayLAPSAudit displays LAPS audit results
func displayLAPSAudit(audit *LAPSAuditResult) {
	coverage := float64(audit.LAPSEnabled) / float64(audit.TotalComputers) * 100

	output.PrintInfo("LAPS Deployment Coverage: %.1f%%", coverage)
	output.Print("")

	// Summary
	output.PrintInfo("Summary:")
	output.Print("  Total Computers:    %d", audit.TotalComputers)
	output.PrintSuccess("  LAPS Enabled:       %d", audit.LAPSEnabled)
	output.PrintError("  LAPS Disabled:      %d", audit.LAPSDisabled)
	if audit.LAPSExpired > 0 {
		output.PrintWarning("  Expired Passwords:  %d", audit.LAPSExpired)
	}
	output.Print("")

	// Show computers WITHOUT LAPS (security risk)
	if len(audit.ComputersWithoutLAPS) > 0 {
		output.PrintError("═══ Computers WITHOUT LAPS (%d) ═══", len(audit.ComputersWithoutLAPS))
		output.PrintWarning("These computers use static local admin passwords!")
		output.Print("")

		displayCount := len(audit.ComputersWithoutLAPS)
		if displayCount > 20 && !output.IsVerboseMode() {
			displayCount = 20
		}

		for i := 0; i < displayCount; i++ {
			comp := audit.ComputersWithoutLAPS[i]
			output.PrintError("[!] %s", comp.Name)
			if comp.OperatingSystem != "" {
				output.PrintVerbose("    OS: %s", comp.OperatingSystem)
			}
			output.PrintVerbose("    DN: %s", comp.DN)
		}

		if len(audit.ComputersWithoutLAPS) > 20 && !output.IsVerboseMode() {
			output.Print("")
			output.PrintInfo("... and %d more (use -v to see all)", len(audit.ComputersWithoutLAPS)-20)
		}

		output.Print("")
	}

	// Show LAPS-enabled computers in verbose mode
	if output.IsVerboseMode() && len(audit.ComputersWithLAPS) > 0 {
		output.PrintSuccess("═══ Computers WITH LAPS (%d) ═══", len(audit.ComputersWithLAPS))
		output.Print("")

		for _, comp := range audit.ComputersWithLAPS {
			output.PrintSuccess("[✓] %s", comp.Name)
			if comp.OperatingSystem != "" {
				output.PrintVerbose("    OS: %s", comp.OperatingSystem)
			}
			if comp.PasswordExpiry != "" {
				expiry := parseLAPSExpiry(comp.PasswordExpiry)
				output.PrintVerbose("    Password Expires: %s", expiry)
			}
		}
		output.Print("")
	}

	// Security assessment
	output.Print("═══════════════════════════════════════════════════════════")
	if coverage < 50 {
		output.PrintError("CRITICAL: Less than 50%% LAPS coverage!")
	} else if coverage < 80 {
		output.PrintWarning("WARNING: LAPS coverage below 80%%")
	} else if coverage < 100 {
		output.PrintWarning("GOOD: LAPS coverage above 80%% but not complete")
	} else {
		output.PrintSuccess("EXCELLENT: 100%% LAPS coverage!")
	}

	output.Print("")
	output.PrintWarning("Security Recommendations:")
	if audit.LAPSDisabled > 0 {
		output.PrintInfo("  1. Deploy LAPS to all %d computers without it", audit.LAPSDisabled)
		output.PrintInfo("  2. Ensure LAPS GPO is applied to all computer OUs")
	}
	if audit.LAPSExpired > 0 {
		output.PrintInfo("  3. Investigate %d computers with expired LAPS passwords", audit.LAPSExpired)
	}
	output.PrintInfo("  4. Audit who can read LAPS passwords (see above)")
	output.PrintInfo("  5. Monitor LAPS password access in event logs")
}

// checkLAPSPermissions checks who can read LAPS passwords
func checkLAPSPermissions(ctx *auth.Context) error {
	// This is a simplified check - full implementation would parse ACLs
	// For now, just try to read LAPS passwords as current user

	filter := "(&(objectCategory=computer)(ms-Mcs-AdmPwd=*))"
	attributes := []string{"sAMAccountName", "ms-Mcs-AdmPwd"}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return err
	}

	canRead := 0
	for _, entry := range result.Entries {
		if entry.GetAttributeValue("ms-Mcs-AdmPwd") != "" {
			canRead++
		}
	}

	if canRead > 0 {
		output.PrintWarning("⚠ Current user can read LAPS passwords on %d computer(s)!", canRead)
		output.PrintInfo("  → Use: stingad laps [--target COMPUTER$]")
	} else {
		output.PrintSuccess("✓ Current user cannot read LAPS passwords (expected)")
	}

	return nil
}

// isLAPSExpired checks if a LAPS password is expired
func isLAPSExpired(expiryStr string) bool {
	// LAPS expiry is in Windows filetime format
	// Convert to time and check if expired
	expiry := parseLAPSExpiry(expiryStr)
	if expiry == "Never" || expiry == "Unknown" {
		return false
	}

	// Simple check - if expiry string contains past date indicators
	// Full implementation would parse the actual timestamp
	return strings.Contains(strings.ToLower(expiry), "ago") ||
		strings.Contains(strings.ToLower(expiry), "past")
}

// parseLAPSExpiry parses LAPS expiration time
func parseLAPSExpiry(expiryStr string) string {
	if expiryStr == "" || expiryStr == "0" {
		return "Never"
	}

	// LAPS stores time in Windows FILETIME format (100-nanosecond intervals since 1601-01-01)
	// This is a simplified display
	const ticksPerSecond = 10000000
	const epochDiff = 116444736000000000 // Ticks between 1601 and 1970

	// Try to parse as integer
	var ticks int64
	if _, err := fmt.Sscanf(expiryStr, "%d", &ticks); err == nil {
		unixTime := (ticks - epochDiff) / ticksPerSecond
		expiry := time.Unix(unixTime, 0)

		if expiry.Before(time.Now()) {
			return fmt.Sprintf("%s (EXPIRED)", expiry.Format("2006-01-02 15:04:05"))
		}
		return expiry.Format("2006-01-02 15:04:05")
	}

	return "Unknown"
}
