package ldap

import (
	"fmt"
	"sort"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// SPNEntry represents a Service Principal Name entry
type SPNEntry struct {
	Account     string
	AccountType string // User or Computer
	SPN         string
	Service     string
	Hostname    string
}

// EnumerateSPNs enumerates all Service Principal Names in the domain
func EnumerateSPNs() error {
	output.PrintHeader("SPN Enumeration")
	output.PrintInfo("Scanning for Service Principal Names...")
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

	// Search for all objects with SPNs (users and computers)
	filter := "(servicePrincipalName=*)"
	attributes := []string{
		"sAMAccountName",
		"servicePrincipalName",
		"objectClass",
		"distinguishedName",
		"description",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query SPNs: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No SPNs found in domain")
		return nil
	}

	// Parse SPNs
	var spns []*SPNEntry
	for _, entry := range result.Entries {
		account := entry.GetAttributeValue("sAMAccountName")
		objectClasses := entry.GetAttributeValues("objectClass")

		// Determine if it's a user or computer
		accountType := "User"
		for _, class := range objectClasses {
			if strings.EqualFold(class, "computer") {
				accountType = "Computer"
				break
			}
		}

		// Get all SPNs for this account
		spnValues := entry.GetAttributeValues("servicePrincipalName")
		for _, spn := range spnValues {
			service, hostname := parseSPN(spn)
			spns = append(spns, &SPNEntry{
				Account:     account,
				AccountType: accountType,
				SPN:         spn,
				Service:     service,
				Hostname:    hostname,
			})
		}
	}

	output.PrintSuccess("Found %d SPN(s) across %d account(s)", len(spns), len(result.Entries))
	output.Print("")

	displaySPNs(spns)

	return nil
}

// parseSPN parses a SPN into service and hostname
func parseSPN(spn string) (service, hostname string) {
	// SPN format: service/hostname:port
	parts := strings.SplitN(spn, "/", 2)
	if len(parts) == 2 {
		service = parts[0]
		// Remove port if present
		hostParts := strings.SplitN(parts[1], ":", 2)
		hostname = hostParts[0]
	} else {
		service = spn
		hostname = ""
	}
	return
}

// displaySPNs displays SPNs grouped by service type
func displaySPNs(spns []*SPNEntry) {
	// Group by service type
	byService := make(map[string][]*SPNEntry)
	for _, spn := range spns {
		byService[spn.Service] = append(byService[spn.Service], spn)
	}

	// Get sorted service types
	var services []string
	for service := range byService {
		services = append(services, service)
	}
	sort.Strings(services)

	// Display by service type
	for _, service := range services {
		entries := byService[service]
		output.PrintWarning("═══ %s (%d) ═══", service, len(entries))
		output.Print("")

		// Group by account to avoid duplication
		displayed := make(map[string]bool)
		for _, entry := range entries {
			key := entry.Account + "|" + entry.SPN
			if displayed[key] {
				continue
			}
			displayed[key] = true

			icon := "[+]"
			if entry.AccountType == "User" {
				icon = "[!]"
			}

			output.Print("%s %s (%s)", icon, entry.Account, entry.AccountType)
			output.PrintVerbose("    SPN: %s", entry.SPN)
			if entry.Hostname != "" && entry.Hostname != entry.Account {
				output.PrintVerbose("    Host: %s", entry.Hostname)
			}
		}
		output.Print("")
	}

	// Summary by account type
	userCount := 0
	computerCount := 0
	for _, spn := range spns {
		if spn.AccountType == "User" {
			userCount++
		} else {
			computerCount++
		}
	}

	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  User SPNs:      %d", userCount)
	output.Print("  Computer SPNs:  %d", computerCount)
	output.Print("  Total SPNs:     %d", len(spns))
	output.Print("")
	output.PrintWarning("Attack Opportunities:")
	if userCount > 0 {
		output.PrintInfo("  • Kerberoast user accounts with SPNs")
		output.PrintInfo("    → stingad kerberoast")
	}
	output.PrintInfo("  • Identify running services for lateral movement")
	output.PrintInfo("  • Map service infrastructure")
}

// EnumerateSPNsByService enumerates SPNs for a specific service
func EnumerateSPNsByService(serviceType string) error {
	output.PrintHeader(fmt.Sprintf("SPN Enumeration - %s Service", serviceType))
	output.PrintInfo("Scanning for %s SPNs...", serviceType)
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

	// Search for specific service type
	filter := fmt.Sprintf("(servicePrincipalName=%s/*)", serviceType)
	attributes := []string{
		"sAMAccountName",
		"servicePrincipalName",
		"objectClass",
		"distinguishedName",
	}

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return fmt.Errorf("failed to query SPNs: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No %s SPNs found", serviceType)
		return nil
	}

	output.PrintSuccess("Found %d account(s) with %s SPN", len(result.Entries), serviceType)
	output.Print("")

	for i, entry := range result.Entries {
		account := entry.GetAttributeValue("sAMAccountName")
		spnValues := entry.GetAttributeValues("servicePrincipalName")

		if i > 0 {
			output.Print("")
		}

		output.PrintInfo("[+] %s", account)
		for _, spn := range spnValues {
			if strings.HasPrefix(spn, serviceType+"/") {
				output.PrintVerbose("    %s", spn)
			}
		}
	}

	return nil
}
