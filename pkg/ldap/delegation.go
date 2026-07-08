package ldap

import (
	"fmt"
	"strconv"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// DelegationAccount represents an account with delegation configured
type DelegationAccount struct {
	Name              string
	DistinguishedName string
	ObjectType        string // User or Computer
	DelegationType    string // Unconstrained, Constrained, RBCD
	AllowedServices   []string
	AllowedAccounts   []string
}

// EnumerateDelegation finds all accounts with delegation configured
func EnumerateDelegation() error {
	output.PrintHeader("Delegation Discovery")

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

	var totalFound int

	// Find unconstrained delegation
	output.PrintInfo("Searching for Unconstrained Delegation...")
	unconstrained, err := findUnconstrainedDelegation(ctx)
	if err != nil {
		output.PrintWarning("Failed to enumerate unconstrained delegation: %v", err)
	} else {
		displayUnconstrainedDelegation(unconstrained)
		totalFound += len(unconstrained)
	}

	// Find constrained delegation
	output.PrintInfo("Searching for Constrained Delegation...")
	constrained, err := findConstrainedDelegation(ctx)
	if err != nil {
		output.PrintWarning("Failed to enumerate constrained delegation: %v", err)
	} else {
		displayConstrainedDelegation(constrained)
		totalFound += len(constrained)
	}

	// Find RBCD
	output.PrintInfo("Searching for Resource-Based Constrained Delegation...")
	rbcd, err := findRBCD(ctx)
	if err != nil {
		output.PrintWarning("Failed to enumerate RBCD: %v", err)
	} else {
		displayRBCD(rbcd)
		totalFound += len(rbcd)
	}

	output.Print("")
	if totalFound == 0 {
		output.PrintSuccess("No delegation configurations found")
	} else {
		output.PrintWarning("Found %d account(s) with delegation configured", totalFound)
	}

	return nil
}

// findUnconstrainedDelegation finds accounts with unconstrained delegation
func findUnconstrainedDelegation(ctx *auth.Context) ([]*DelegationAccount, error) {
	// TRUSTED_FOR_DELEGATION flag (0x80000 = 524288)
	// Exclude domain controllers (they have this by default)
	filter := "(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"objectClass",
		"userAccountControl",
		"servicePrincipalName",
	}

	searchRequest := ldap.NewSearchRequest(
		ctx.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		attributes,
		nil,
	)

	result, err := ctx.Conn.Search(searchRequest)
	if err != nil {
		return nil, err
	}

	var accounts []*DelegationAccount
	for _, entry := range result.Entries {
		objectClasses := entry.GetAttributeValues("objectClass")
		objectType := "Unknown"

		if contains(objectClasses, "computer") {
			objectType = "Computer"
		} else if contains(objectClasses, "user") {
			objectType = "User"
		}

		account := &DelegationAccount{
			Name:              entry.GetAttributeValue("sAMAccountName"),
			DistinguishedName: entry.GetAttributeValue("distinguishedName"),
			ObjectType:        objectType,
			DelegationType:    "Unconstrained",
		}

		accounts = append(accounts, account)
	}

	return accounts, nil
}

// findConstrainedDelegation finds accounts with constrained delegation
func findConstrainedDelegation(ctx *auth.Context) ([]*DelegationAccount, error) {
	// Accounts with msDS-AllowedToDelegateTo attribute
	filter := "(msDS-AllowedToDelegateTo=*)"

	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"objectClass",
		"msDS-AllowedToDelegateTo",
	}

	searchRequest := ldap.NewSearchRequest(
		ctx.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		attributes,
		nil,
	)

	result, err := ctx.Conn.Search(searchRequest)
	if err != nil {
		return nil, err
	}

	var accounts []*DelegationAccount
	for _, entry := range result.Entries {
		objectClasses := entry.GetAttributeValues("objectClass")
		objectType := "Unknown"

		if contains(objectClasses, "computer") {
			objectType = "Computer"
		} else if contains(objectClasses, "user") {
			objectType = "User"
		}

		account := &DelegationAccount{
			Name:              entry.GetAttributeValue("sAMAccountName"),
			DistinguishedName: entry.GetAttributeValue("distinguishedName"),
			ObjectType:        objectType,
			DelegationType:    "Constrained",
			AllowedServices:   entry.GetAttributeValues("msDS-AllowedToDelegateTo"),
		}

		accounts = append(accounts, account)
	}

	return accounts, nil
}

// findRBCD finds accounts with resource-based constrained delegation
func findRBCD(ctx *auth.Context) ([]*DelegationAccount, error) {
	// Accounts with msDS-AllowedToActOnBehalfOfOtherIdentity attribute
	filter := "(msDS-AllowedToActOnBehalfOfOtherIdentity=*)"

	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"objectClass",
		"msDS-AllowedToActOnBehalfOfOtherIdentity",
	}

	searchRequest := ldap.NewSearchRequest(
		ctx.BaseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		filter,
		attributes,
		nil,
	)

	result, err := ctx.Conn.Search(searchRequest)
	if err != nil {
		return nil, err
	}

	var accounts []*DelegationAccount
	for _, entry := range result.Entries {
		objectClasses := entry.GetAttributeValues("objectClass")
		objectType := "Unknown"

		if contains(objectClasses, "computer") {
			objectType = "Computer"
		} else if contains(objectClasses, "user") {
			objectType = "User"
		}

		account := &DelegationAccount{
			Name:              entry.GetAttributeValue("sAMAccountName"),
			DistinguishedName: entry.GetAttributeValue("distinguishedName"),
			ObjectType:        objectType,
			DelegationType:    "RBCD",
		}

		accounts = append(accounts, account)
	}

	return accounts, nil
}

// displayUnconstrainedDelegation displays unconstrained delegation results
func displayUnconstrainedDelegation(accounts []*DelegationAccount) {
	if len(accounts) == 0 {
		output.PrintVerbose("No unconstrained delegation found")
		return
	}

	output.Print("")
	output.PrintError("⚠️  UNCONSTRAINED DELEGATION FOUND - CRITICAL!")
	output.Print("    Compromise these accounts = Instant Domain Admin")
	output.Print("")

	for i, account := range accounts {
		output.Print("[%d] %s (%s)", i+1, account.Name, account.ObjectType)
		output.PrintVerbose("    DN: %s", account.DistinguishedName)
		output.Print("")
	}

	output.PrintWarning("Exploitation: Coerce authentication from DC → Compromise domain")
	output.PrintInfo("Tools: Rubeus monitor /interval:5")
}

// displayConstrainedDelegation displays constrained delegation results
func displayConstrainedDelegation(accounts []*DelegationAccount) {
	if len(accounts) == 0 {
		output.PrintVerbose("No constrained delegation found")
		return
	}

	output.Print("")
	output.PrintWarning("CONSTRAINED DELEGATION FOUND")
	output.Print("  %d account(s) allowed to delegate to specific services", len(accounts))
	output.Print("")

	for i, account := range accounts {
		output.Print("[%d] %s (%s)", i+1, account.Name, account.ObjectType)
		output.PrintVerbose("    DN: %s", account.DistinguishedName)

		if len(account.AllowedServices) > 0 {
			output.Print("    Allowed to delegate to:")
			for _, service := range account.AllowedServices {
				output.Print("      - %s", service)
			}
		}
		output.Print("")
	}

	output.PrintInfo("Exploitation: If you compromise this account, impersonate any user to target services")
	output.PrintInfo("Tools: Rubeus s4u /user:<account> /rc4:<hash> /impersonateuser:<DA> /msdsspn:<target>")
}

// displayRBCD displays RBCD results
func displayRBCD(accounts []*DelegationAccount) {
	if len(accounts) == 0 {
		output.PrintVerbose("No RBCD found")
		return
	}

	output.Print("")
	output.PrintInfo("RESOURCE-BASED CONSTRAINED DELEGATION (RBCD)")
	output.Print("  %d account(s) with RBCD configured", len(accounts))
	output.Print("")

	for i, account := range accounts {
		output.Print("[%d] %s (%s)", i+1, account.Name, account.ObjectType)
		output.PrintVerbose("    DN: %s", account.DistinguishedName)
		output.Print("    Use 'stingad rbcd-get --target %s' for details", account.Name)
		output.Print("")
	}

	output.PrintInfo("Exploitation: If you have WriteDACL, configure RBCD to gain control")
	output.PrintInfo("Tools: stingad rbcd-set --target <victim> --controlled <your account>")
}

// contains checks if a string slice contains a specific value
func contains(slice []string, val string) bool {
	for _, item := range slice {
		if item == val {
			return true
		}
	}
	return false
}

// getUserAccountControl parses the userAccountControl flags
func getUserAccountControl(entry *ldap.Entry) int {
	uacStr := entry.GetAttributeValue("userAccountControl")
	if uacStr == "" {
		return 0
	}
	uac, _ := strconv.Atoi(uacStr)
	return uac
}
