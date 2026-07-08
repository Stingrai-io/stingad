package ldap

import (
	"fmt"
	"strconv"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// PasswordPolicy represents domain password policy settings
type PasswordPolicy struct {
	LockoutThreshold         int
	LockoutDuration          time.Duration
	LockoutObservationWindow time.Duration
	MinPasswordLength        int
	PasswordComplexity       bool
	PasswordHistoryLength    int
	MaxPasswordAge           time.Duration
	MinPasswordAge           time.Duration
	ReversibleEncryption     bool
}

// GetPasswordPolicy retrieves the domain password policy
func GetPasswordPolicy() error {
	output.PrintHeader("Domain Password Policy")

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

	// Get domain DN
	baseDN := ctx.BaseDN

	// Search for domain object
	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeBaseObject,
		ldap.NeverDerefAliases,
		0, 0, false,
		"(objectClass=domain)",
		[]string{
			"lockoutThreshold",
			"lockoutDuration",
			"lockoutObservationWindow",
			"minPwdLength",
			"pwdProperties",
			"pwdHistoryLength",
			"maxPwdAge",
			"minPwdAge",
			"distinguishedName",
			"name",
		},
		nil,
	)

	result, err := ctx.Conn.Search(searchRequest)
	if err != nil {
		return fmt.Errorf("failed to query domain policy: %v", err)
	}

	if len(result.Entries) == 0 {
		return fmt.Errorf("no domain policy found")
	}

	entry := result.Entries[0]

	// Parse policy values
	policy := &PasswordPolicy{}

	// Lockout threshold (0 = never lock out)
	if val := entry.GetAttributeValue("lockoutThreshold"); val != "" {
		policy.LockoutThreshold, _ = strconv.Atoi(val)
	}

	// Lockout duration (in 100-nanosecond intervals, negative value)
	if val := entry.GetAttributeValue("lockoutDuration"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		policy.LockoutDuration = convertFileTime(duration)
	}

	// Lockout observation window
	if val := entry.GetAttributeValue("lockoutObservationWindow"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		policy.LockoutObservationWindow = convertFileTime(duration)
	}

	// Minimum password length
	if val := entry.GetAttributeValue("minPwdLength"); val != "" {
		policy.MinPasswordLength, _ = strconv.Atoi(val)
	}

	// Password properties (bit flags)
	if val := entry.GetAttributeValue("pwdProperties"); val != "" {
		props, _ := strconv.Atoi(val)
		policy.PasswordComplexity = (props & 0x1) != 0    // DOMAIN_PASSWORD_COMPLEX
		policy.ReversibleEncryption = (props & 0x10) != 0 // DOMAIN_PASSWORD_STORE_CLEARTEXT
	}

	// Password history length
	if val := entry.GetAttributeValue("pwdHistoryLength"); val != "" {
		policy.PasswordHistoryLength, _ = strconv.Atoi(val)
	}

	// Maximum password age
	if val := entry.GetAttributeValue("maxPwdAge"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		policy.MaxPasswordAge = convertFileTime(duration)
	}

	// Minimum password age
	if val := entry.GetAttributeValue("minPwdAge"); val != "" {
		duration, _ := strconv.ParseInt(val, 10, 64)
		policy.MinPasswordAge = convertFileTime(duration)
	}

	// Display the policy
	displayPasswordPolicy(policy)

	return nil
}

// convertFileTime converts Windows FILETIME (100-nanosecond intervals) to Go duration
// Note: Active Directory stores these as negative values
func convertFileTime(fileTime int64) time.Duration {
	if fileTime == 0 {
		return 0
	}

	// Make positive and convert from 100-nanosecond intervals to nanoseconds
	if fileTime < 0 {
		fileTime = -fileTime
	}

	// Convert to nanoseconds (multiply by 100)
	nanoseconds := fileTime * 100

	return time.Duration(nanoseconds)
}

// displayPasswordPolicy displays the password policy in a readable format
func displayPasswordPolicy(policy *PasswordPolicy) {
	output.Print("")
	output.PrintInfo("Lockout Policy")
	output.Print("  Lockout Threshold:        %s", formatLockoutThreshold(policy.LockoutThreshold))

	if policy.LockoutThreshold > 0 {
		output.Print("  Lockout Duration:         %s", formatDuration(policy.LockoutDuration))
		output.Print("  Observation Window:       %s", formatDuration(policy.LockoutObservationWindow))

		// Calculate safe attempts
		if policy.LockoutThreshold > 0 {
			safeAttempts := policy.LockoutThreshold - 1
			if safeAttempts < 1 {
				safeAttempts = 0
			}
			output.PrintWarning("Safe password spray attempts: %d (threshold - 1)", safeAttempts)
		}
	}

	output.Print("")
	output.PrintInfo("Password Policy")
	output.Print("  Minimum Length:           %d characters", policy.MinPasswordLength)
	output.Print("  Complexity Required:      %s", formatBool(policy.PasswordComplexity))
	output.Print("  Password History:         %d passwords", policy.PasswordHistoryLength)
	output.Print("  Maximum Age:              %s", formatDuration(policy.MaxPasswordAge))
	output.Print("  Minimum Age:              %s", formatDuration(policy.MinPasswordAge))
	output.Print("  Reversible Encryption:    %s", formatBool(policy.ReversibleEncryption))

	output.Print("")

	// Security warnings
	if policy.LockoutThreshold == 0 {
		output.PrintSuccess("No account lockout policy - unlimited password spray attempts possible!")
	} else if policy.LockoutThreshold >= 5 {
		output.PrintWarning("Lockout threshold is %d - moderate password spraying possible", policy.LockoutThreshold)
	} else {
		output.PrintError("Lockout threshold is %d - password spraying is risky!", policy.LockoutThreshold)
	}

	if !policy.PasswordComplexity {
		output.PrintWarning("Password complexity NOT required - weak passwords likely!")
	}

	if policy.MinPasswordLength < 8 {
		output.PrintWarning("Minimum password length is only %d characters", policy.MinPasswordLength)
	}

	if policy.ReversibleEncryption {
		output.PrintError("Reversible encryption enabled - passwords stored in cleartext!")
	}
}

// formatLockoutThreshold formats the lockout threshold
func formatLockoutThreshold(threshold int) string {
	if threshold == 0 {
		return "Never (no lockout)"
	}
	return fmt.Sprintf("%d invalid attempts", threshold)
}

// formatDuration formats a duration in a human-readable format
func formatDuration(d time.Duration) string {
	if d == 0 {
		return "Not set"
	}

	// Convert to minutes
	minutes := int(d.Minutes())

	if minutes < 60 {
		return fmt.Sprintf("%d minutes", minutes)
	}

	hours := minutes / 60
	remainingMinutes := minutes % 60

	if hours < 24 {
		if remainingMinutes == 0 {
			return fmt.Sprintf("%d hours", hours)
		}
		return fmt.Sprintf("%d hours %d minutes", hours, remainingMinutes)
	}

	days := hours / 24
	remainingHours := hours % 24

	if remainingHours == 0 {
		return fmt.Sprintf("%d days", days)
	}
	return fmt.Sprintf("%d days %d hours", days, remainingHours)
}

// formatBool formats a boolean value
func formatBool(val bool) string {
	if val {
		return "Yes"
	}
	return "No"
}
