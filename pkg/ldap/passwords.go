package ldap

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// UserWithPassword represents a user with a potential password in attributes
type UserWithPassword struct {
	Username     string
	DisplayName  string
	Description  string
	Info         string
	Comment      string
	PasswordHint string
	DN           string
}

// FindPasswordsInDescription searches for passwords in user descriptions and other attributes
func FindPasswordsInDescription() error {
	output.PrintHeader("Password Hunter - Search User Attributes")
	output.PrintInfo("Searching for passwords in user descriptions, comments, and info fields...")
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

	output.PrintVerbose("Searching in: %s", ctx.BaseDN)

	// Search for all user objects
	filter := "(&(objectClass=user)(objectCategory=person))"
	attributes := []string{
		"sAMAccountName",
		"displayName",
		"distinguishedName",
		"description",
		"info",
		"comment",
		"userParameters", // Sometimes contains password hints
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query users: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No users found")
		return nil
	}

	output.PrintInfo("Checking %d user(s) for passwords in attributes...", len(result.Entries))
	output.Print("")

	// Parse and check for passwords
	var findings []*UserWithPassword
	passwordPatterns := getPasswordPatterns()

	for _, entry := range result.Entries {
		user := &UserWithPassword{
			Username:    entry.GetAttributeValue("sAMAccountName"),
			DisplayName: entry.GetAttributeValue("displayName"),
			Description: entry.GetAttributeValue("description"),
			Info:        entry.GetAttributeValue("info"),
			Comment:     entry.GetAttributeValue("comment"),
			DN:          entry.GetAttributeValue("distinguishedName"),
		}

		// Check if any attribute contains password-like strings
		if containsPassword(user, passwordPatterns) {
			findings = append(findings, user)
		}
	}

	// Display findings
	if len(findings) == 0 {
		output.PrintSuccess("No passwords found in user attributes!")
		output.PrintInfo("This is good - passwords should never be stored in plaintext LDAP attributes")
		return nil
	}

	output.PrintError("Found %d user(s) with potential passwords in attributes!", len(findings))
	output.Print("")

	for i, user := range findings {
		if i > 0 {
			output.Print("")
		}

		output.PrintError("[!] %s", user.Username)
		if user.DisplayName != "" {
			output.Print("    Display Name: %s", user.DisplayName)
		}
		output.PrintVerbose("    DN: %s", user.DN)

		// Display which attributes contain passwords
		if user.Description != "" && matchesPasswordPattern(user.Description, passwordPatterns) {
			output.PrintWarning("    Description: %s", user.Description)
		}
		if user.Info != "" && matchesPasswordPattern(user.Info, passwordPatterns) {
			output.PrintWarning("    Info: %s", user.Info)
		}
		if user.Comment != "" && matchesPasswordPattern(user.Comment, passwordPatterns) {
			output.PrintWarning("    Comment: %s", user.Comment)
		}
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintError("SECURITY RISK: Passwords in LDAP Attributes")
	output.Print("")
	output.PrintWarning("Impact:")
	output.PrintInfo("  • Any authenticated user can read these attributes")
	output.PrintInfo("  • Passwords may be reused for other accounts")
	output.PrintInfo("  • Common in legacy environments or lazy admins")
	output.Print("")
	output.PrintWarning("Remediation:")
	output.PrintInfo("  1. Remove passwords from user descriptions/comments")
	output.PrintInfo("  2. Reset affected user passwords")
	output.PrintInfo("  3. Educate administrators on proper credential management")
	output.PrintInfo("  4. Use LAPS for local admin passwords instead")

	return nil
}

// getPasswordPatterns returns regex patterns that indicate passwords
func getPasswordPatterns() []*regexp.Regexp {
	patterns := []string{
		// Common password keywords
		`(?i)pass(word)?[\s:=]+\S+`,
		`(?i)pwd[\s:=]+\S+`,
		`(?i)pw[\s:=]+\S+`,
		`(?i)password\s+is\s+\S+`,
		`(?i)pass\s*=\s*\S+`,
		`(?i)cred(ential)?s?[\s:=]+\S+`,

		// Pattern like "Password: xyz123"
		`(?i)password:\s*\S+`,
		`(?i)pass:\s*\S+`,
		`(?i)pw:\s*\S+`,

		// Pattern like "pwd=xyz123"
		`(?i)pwd=\S+`,
		`(?i)pass=\S+`,
		`(?i)password=\S+`,

		// Hints like "temp password: xyz"
		`(?i)temp(orary)?\s+pass(word)?[\s:=]+\S+`,
		`(?i)initial\s+pass(word)?[\s:=]+\S+`,
		`(?i)default\s+pass(word)?[\s:=]+\S+`,
		`(?i)new\s+pass(word)?[\s:=]+\S+`,

		// Common formats
		`(?i)account.*pass(word)?[\s:=]+\S+`,
		`(?i)login.*pass(word)?[\s:=]+\S+`,
	}

	var compiled []*regexp.Regexp
	for _, pattern := range patterns {
		if re, err := regexp.Compile(pattern); err == nil {
			compiled = append(compiled, re)
		}
	}

	return compiled
}

// containsPassword checks if any user attribute contains password-like strings
func containsPassword(user *UserWithPassword, patterns []*regexp.Regexp) bool {
	attributes := []string{
		user.Description,
		user.Info,
		user.Comment,
	}

	for _, attr := range attributes {
		if attr != "" && matchesPasswordPattern(attr, patterns) {
			return true
		}
	}

	return false
}

// matchesPasswordPattern checks if a string matches any password pattern
func matchesPasswordPattern(text string, patterns []*regexp.Regexp) bool {
	// Skip if empty
	if strings.TrimSpace(text) == "" {
		return false
	}

	// Check against patterns
	for _, pattern := range patterns {
		if pattern.MatchString(text) {
			return true
		}
	}

	return false
}

// FindAdminSDHolder identifies accounts protected by AdminSDHolder
func FindAdminSDHolder() error {
	output.PrintHeader("AdminSDHolder Protected Accounts")
	output.PrintInfo("Identifying privileged accounts protected by AdminSDHolder...")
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

	// Search for users with adminCount=1
	// AdminSDHolder protection is indicated by adminCount attribute
	filter := "(&(objectClass=user)(adminCount=1))"
	attributes := []string{
		"sAMAccountName",
		"displayName",
		"distinguishedName",
		"description",
		"memberOf",
		"adminCount",
		"whenCreated",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query AdminSDHolder accounts: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No AdminSDHolder protected accounts found")
		return nil
	}

	output.PrintInfo("Found %d protected account(s)", len(result.Entries))
	output.Print("")

	// Display protected accounts
	for i, entry := range result.Entries {
		if i > 0 {
			output.Print("")
		}

		username := entry.GetAttributeValue("sAMAccountName")
		displayName := entry.GetAttributeValue("displayName")
		dn := entry.GetAttributeValue("distinguishedName")
		description := entry.GetAttributeValue("description")
		created := entry.GetAttributeValue("whenCreated")
		groups := entry.GetAttributeValues("memberOf")

		output.PrintWarning("[*] %s", username)
		if displayName != "" {
			output.Print("    Display Name: %s", displayName)
		}
		if description != "" {
			output.PrintVerbose("    Description: %s", description)
		}
		output.PrintVerbose("    DN: %s", dn)

		if created != "" && output.IsVerboseMode() {
			output.PrintVerbose("    Created: %s", created)
		}

		if len(groups) > 0 && output.IsVerboseMode() {
			output.PrintVerbose("    Member of %d group(s):", len(groups))
			for _, group := range groups {
				// Extract CN from DN
				parts := strings.Split(group, ",")
				if len(parts) > 0 {
					groupName := strings.TrimPrefix(parts[0], "CN=")
					output.PrintVerbose("      - %s", groupName)
				}
			}
		}
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("About AdminSDHolder:")
	output.Print("")
	output.PrintInfo("AdminSDHolder is a security mechanism that protects privileged accounts.")
	output.PrintInfo("Accounts with adminCount=1 have their ACLs reset every 60 minutes by")
	output.PrintInfo("the SDProp process, preventing unauthorized permission changes.")
	output.Print("")
	output.PrintWarning("Security Note:")
	output.PrintInfo("  • These are high-value targets for attackers")
	output.PrintInfo("  • Compromise of these accounts = domain admin access")
	output.PrintInfo("  • Monitor these accounts for suspicious activity")
	output.PrintInfo("  • Ensure strong passwords and MFA are enforced")

	return nil
}

// FindEmptyPasswords searches for accounts that might have empty or weak passwords
func FindEmptyPasswords() error {
	output.PrintHeader("Empty/Weak Password Detection")
	output.PrintInfo("Searching for accounts with password issues...")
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

	// Search for users with PASSWD_NOTREQD flag
	// userAccountControl & 0x0020 = PASSWD_NOTREQD (32)
	filter := "(&(objectClass=user)(objectCategory=person)(userAccountControl:1.2.840.113556.1.4.803:=32))"
	attributes := []string{
		"sAMAccountName",
		"displayName",
		"distinguishedName",
		"description",
		"userAccountControl",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query accounts: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintSuccess("No accounts found with PASSWD_NOTREQD flag")
		output.PrintInfo("This is good - all accounts require passwords")
		return nil
	}

	output.PrintError("Found %d account(s) with PASSWD_NOTREQD flag!", len(result.Entries))
	output.Print("")

	// Display findings
	for i, entry := range result.Entries {
		if i > 0 {
			output.Print("")
		}

		username := entry.GetAttributeValue("sAMAccountName")
		displayName := entry.GetAttributeValue("displayName")
		dn := entry.GetAttributeValue("distinguishedName")
		description := entry.GetAttributeValue("description")

		output.PrintError("[!] %s", username)
		if displayName != "" {
			output.Print("    Display Name: %s", displayName)
		}
		if description != "" {
			output.PrintVerbose("    Description: %s", description)
		}
		output.PrintVerbose("    DN: %s", dn)
		output.PrintWarning("    🔥 Password not required!")
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintError("SECURITY RISK: Accounts Without Password Requirement")
	output.Print("")
	output.PrintWarning("Impact:")
	output.PrintInfo("  • These accounts may have empty or very weak passwords")
	output.PrintInfo("  • Easy targets for password spraying or brute force")
	output.PrintInfo("  • Violates security best practices")
	output.Print("")
	output.PrintWarning("Remediation:")
	output.PrintInfo("  1. Set strong passwords for these accounts")
	output.PrintInfo("  2. Remove PASSWD_NOTREQD flag from userAccountControl")
	output.PrintInfo("  3. Enforce password policy via GPO")
	output.PrintInfo("  4. Disable unnecessary accounts")

	return nil
}
