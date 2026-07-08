package ldap

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// PasswordSettingsObject represents a fine-grained password policy
type PasswordSettingsObject struct {
	Name                     string
	DistinguishedName        string
	Precedence               int
	MinPasswordLength        int
	ComplexityEnabled        bool
	ReversibleEncryption     bool
	LockoutThreshold         int
	LockoutDuration          time.Duration
	LockoutObservationWindow time.Duration
	MinPasswordAge           time.Duration
	MaxPasswordAge           time.Duration
	PasswordHistoryLength    int
	AppliesTo                []string
}

// EnumeratePSO enumerates Password Settings Objects (fine-grained password policies)
func EnumeratePSO() error {
	output.PrintHeader("Password Settings Objects (PSO)")
	output.PrintInfo("Fine-grained password policies that override default domain policy")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return fmt.Errorf("failed to connect to LDAP: %v", err)
		}
	}

	// Search for PSOs in Password Settings Container
	baseDN := fmt.Sprintf("CN=Password Settings Container,CN=System,%s", ctx.BaseDN)

	filter := "(objectClass=msDS-PasswordSettings)"
	attributes := []string{
		"cn",
		"distinguishedName",
		"msDS-PasswordSettingsPrecedence",
		"msDS-MinimumPasswordLength",
		"msDS-PasswordComplexityEnabled",
		"msDS-PasswordReversibleEncryptionEnabled",
		"msDS-LockoutThreshold",
		"msDS-LockoutDuration",
		"msDS-LockoutObservationWindow",
		"msDS-MinimumPasswordAge",
		"msDS-MaximumPasswordAge",
		"msDS-PasswordHistoryLength",
		"msDS-PSOAppliesTo",
	}

	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		attributes,
		nil,
	)

	result, err := ctx.Conn.Search(searchRequest)
	if err != nil {
		// PSO container might not exist in all domains
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			output.PrintInfo("No Password Settings Container found")
			output.PrintVerbose("This domain does not use fine-grained password policies")
			return nil
		}
		return fmt.Errorf("failed to search PSOs: %v", err)
	}

	if len(result.Entries) == 0 {
		output.PrintInfo("No Password Settings Objects found")
		output.PrintVerbose("Default domain policy applies to all users")
		return nil
	}

	output.PrintSuccess("Found %d Password Settings Object(s)", len(result.Entries))
	output.Print("")

	// Parse and display PSOs
	psos := make([]*PasswordSettingsObject, 0, len(result.Entries))
	for _, entry := range result.Entries {
		pso := parsePSO(entry)
		psos = append(psos, pso)
	}

	// Sort by precedence (lower = higher priority)
	// For now, just display them
	for i, pso := range psos {
		displayPSO(pso, i+1)
	}

	// Summary
	output.Print("")
	output.PrintInfo("PSOs are applied in order of precedence (lower number = higher priority)")

	return nil
}

// parsePSO parses a PSO entry from LDAP
func parsePSO(entry *ldap.Entry) *PasswordSettingsObject {
	pso := &PasswordSettingsObject{
		Name:              entry.GetAttributeValue("cn"),
		DistinguishedName: entry.GetAttributeValue("distinguishedName"),
		AppliesTo:         entry.GetAttributeValues("msDS-PSOAppliesTo"),
	}

	// Precedence
	if val := entry.GetAttributeValue("msDS-PasswordSettingsPrecedence"); val != "" {
		pso.Precedence, _ = strconv.Atoi(val)
	}

	// Min password length
	if val := entry.GetAttributeValue("msDS-MinimumPasswordLength"); val != "" {
		pso.MinPasswordLength, _ = strconv.Atoi(val)
	}

	// Complexity enabled
	if val := entry.GetAttributeValue("msDS-PasswordComplexityEnabled"); val != "" {
		pso.ComplexityEnabled = (val == "TRUE")
	}

	// Reversible encryption
	if val := entry.GetAttributeValue("msDS-PasswordReversibleEncryptionEnabled"); val != "" {
		pso.ReversibleEncryption = (val == "TRUE")
	}

	// Lockout threshold
	if val := entry.GetAttributeValue("msDS-LockoutThreshold"); val != "" {
		pso.LockoutThreshold, _ = strconv.Atoi(val)
	}

	// Lockout duration
	if val := entry.GetAttributeValue("msDS-LockoutDuration"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		pso.LockoutDuration = convertFileTime(duration)
	}

	// Lockout observation window
	if val := entry.GetAttributeValue("msDS-LockoutObservationWindow"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		pso.LockoutObservationWindow = convertFileTime(duration)
	}

	// Min password age
	if val := entry.GetAttributeValue("msDS-MinimumPasswordAge"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		pso.MinPasswordAge = convertFileTime(duration)
	}

	// Max password age
	if val := entry.GetAttributeValue("msDS-MaximumPasswordAge"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		pso.MaxPasswordAge = convertFileTime(duration)
	}

	// Password history length
	if val := entry.GetAttributeValue("msDS-PasswordHistoryLength"); val != "" {
		pso.PasswordHistoryLength, _ = strconv.Atoi(val)
	}

	return pso
}

// displayPSO displays a PSO in a readable format
func displayPSO(pso *PasswordSettingsObject, index int) {
	output.Print("═══════════════════════════════════════════════════════════════")
	output.Print("[%d] %s (Precedence: %d)", index, pso.Name, pso.Precedence)
	output.Print("═══════════════════════════════════════════════════════════════")

	output.Print("")
	output.PrintInfo("Lockout Policy")
	output.Print("  Lockout Threshold:        %s", formatLockoutThreshold(pso.LockoutThreshold))
	if pso.LockoutThreshold > 0 {
		output.Print("  Lockout Duration:         %s", formatDuration(pso.LockoutDuration))
		output.Print("  Observation Window:       %s", formatDuration(pso.LockoutObservationWindow))

		safeAttempts := pso.LockoutThreshold - 1
		if safeAttempts < 1 {
			safeAttempts = 0
		}
		if pso.LockoutThreshold > 0 {
			output.PrintWarning("Safe spray attempts: %d", safeAttempts)
		}
	}

	output.Print("")
	output.PrintInfo("Password Policy")
	output.Print("  Minimum Length:           %d characters", pso.MinPasswordLength)
	output.Print("  Complexity Required:      %s", formatBool(pso.ComplexityEnabled))
	output.Print("  Password History:         %d passwords", pso.PasswordHistoryLength)
	output.Print("  Maximum Age:              %s", formatDuration(pso.MaxPasswordAge))
	output.Print("  Minimum Age:              %s", formatDuration(pso.MinPasswordAge))
	output.Print("  Reversible Encryption:    %s", formatBool(pso.ReversibleEncryption))

	// Security warnings
	output.Print("")
	if pso.LockoutThreshold == 0 {
		output.PrintSuccess("✓ No lockout - unlimited spray attempts!")
	} else if pso.LockoutThreshold >= 5 {
		output.PrintWarning("⚠ Lockout threshold: %d - moderate spraying possible", pso.LockoutThreshold)
	} else {
		output.PrintError("✗ Lockout threshold: %d - spraying is risky!", pso.LockoutThreshold)
	}

	if !pso.ComplexityEnabled {
		output.PrintWarning("⚠ Password complexity NOT required - weak passwords likely!")
	}

	if pso.MinPasswordLength < 8 {
		output.PrintWarning("⚠ Minimum length only %d characters", pso.MinPasswordLength)
	}

	if pso.ReversibleEncryption {
		output.PrintError("✗ Reversible encryption enabled - cleartext passwords!")
	}

	// Applies to
	output.Print("")
	output.PrintInfo("Applies To:")
	if len(pso.AppliesTo) == 0 {
		output.Print("  (None - not applied to any users/groups)")
	} else {
		for _, target := range pso.AppliesTo {
			// Extract CN from DN
			cn := extractCN(target)
			output.Print("  - %s", cn)
			output.PrintVerbose("    DN: %s", target)
		}
	}

	output.Print("")
}

// extractCN extracts the CN from a Distinguished Name
func extractCN(dn string) string {
	parts := strings.Split(dn, ",")
	if len(parts) > 0 {
		cnPart := parts[0]
		if strings.HasPrefix(cnPart, "CN=") {
			return strings.TrimPrefix(cnPart, "CN=")
		}
	}
	return dn
}
