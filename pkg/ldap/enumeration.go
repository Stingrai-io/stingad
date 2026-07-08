package ldap

import (
	"fmt"
	"net"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// GetDomainInfo retrieves and displays domain information
func GetDomainInfo() error {
	output.PrintHeader("Domain Information")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Query domain object
	filter := "(objectClass=domain)"
	attributes := []string{
		"distinguishedName",
		"whenCreated",
		"ms-DS-MachineAccountQuota",
		"msDS-Behavior-Version",
		"name",
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to query domain: %w", err)
	}

	if len(result.Entries) == 0 {
		return fmt.Errorf("no domain object found")
	}

	entry := result.Entries[0]

	// Display domain information
	output.PrintSuccess("Domain Name: %s", ctx.Domain)

	if dn := entry.GetAttributeValue("distinguishedName"); dn != "" {
		output.PrintVerbose("Distinguished Name: %s", dn)
	}

	if created := entry.GetAttributeValue("whenCreated"); created != "" {
		output.PrintVerbose("Created: %s", created)
	}

	if funcLevel := entry.GetAttributeValue("msDS-Behavior-Version"); funcLevel != "" {
		levelName := getFunctionalLevelName(funcLevel)
		output.PrintVerbose("Domain Functional Level: %s", levelName)
	}

	if quota := entry.GetAttributeValue("ms-DS-MachineAccountQuota"); quota != "" {
		output.PrintSuccess("Machine Account Quota: %s", quota)
	}

	// Get forest information
	output.PrintVerbose("Forest Root: %s", getForestRoot(ctx))

	return nil
}

// EnumerateDomainControllers lists all domain controllers
func EnumerateDomainControllers() error {
	output.PrintHeader("Domain Controllers")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Query for DCs (userAccountControl has SERVER_TRUST_ACCOUNT bit set: 8192 = 0x2000)
	filter := "(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))"
	attributes := []string{
		"name",
		"dNSHostName",
		"operatingSystem",
		"operatingSystemVersion",
		"distinguishedName",
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to enumerate DCs: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No domain controllers found")
		return nil
	}

	output.PrintSuccess("Found %d Domain Controller(s):", len(result.Entries))
	fmt.Println()

	for _, entry := range result.Entries {
		name := entry.GetAttributeValue("name")
		dnsName := entry.GetAttributeValue("dNSHostName")
		os := entry.GetAttributeValue("operatingSystem")
		osVer := entry.GetAttributeValue("operatingSystemVersion")

		// Resolve IP address
		ip := resolveHostname(dnsName)

		fmt.Printf("    [DC] Name: %s\n", name)
		if dnsName != "" {
			fmt.Printf("         DNS: %s\n", dnsName)
		}
		if ip != "" {
			fmt.Printf("         IP: %s\n", ip)
		}
		if os != "" {
			output.PrintVerbose("         OS: %s %s", os, osVer)
		}
		fmt.Println()
	}

	return nil
}

// EnumerateUsers lists all domain users with security-relevant flags
func EnumerateUsers() error {
	output.PrintHeader("Domain Users")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	filter := "(&(objectClass=user)(objectCategory=person))"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"userAccountControl",
		"servicePrincipalName",
		"badPwdCount",
		"pwdLastSet",
		"memberOf",
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to enumerate users: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No users found")
		return nil
	}

	output.PrintSuccess("Found %d user(s):", len(result.Entries))
	fmt.Println()

	// Track users with interesting properties
	var usersWithSPN, usersNoPreauth, disabledUsers int

	for _, entry := range result.Entries {
		samAccountName := entry.GetAttributeValue("sAMAccountName")
		dn := entry.GetAttributeValue("distinguishedName")
		uac := entry.GetAttributeValue("userAccountControl")
		spns := entry.GetAttributeValues("servicePrincipalName")

		// Parse userAccountControl flags
		var flags []string
		if uac != "" {
			uacInt := parseUAC(uac)

			// Check for interesting flags
			if uacInt&0x400000 != 0 { // DONT_REQ_PREAUTH
				flags = append(flags, "DONT_REQ_PREAUTH")
				usersNoPreauth++
			}
			if uacInt&0x0002 != 0 { // ACCOUNTDISABLE
				flags = append(flags, "DISABLED")
				disabledUsers++
			}
			if len(spns) > 0 {
				flags = append(flags, "HAS_SPN")
				usersWithSPN++
			}
		}

		// Only display users with interesting flags in non-verbose mode
		if len(flags) > 0 || output.IsVerboseMode() {
			fmt.Printf("    [User] %s\n", samAccountName)
			if len(flags) > 0 {
				fmt.Printf("           Flags: %s\n", strings.Join(flags, ", "))
			}
			output.PrintVerbose("           DN: %s", dn)
			if len(spns) > 0 {
				for _, spn := range spns {
					output.PrintVerbose("           SPN: %s", spn)
				}
			}
			fmt.Println()
		}
	}

	// Summary
	output.PrintHeader("Summary")
	fmt.Printf("    Total Users: %d\n", len(result.Entries))
	fmt.Printf("    Users with SPN: %d\n", usersWithSPN)
	fmt.Printf("    Users without Pre-Auth: %d\n", usersNoPreauth)
	fmt.Printf("    Disabled Users: %d\n", disabledUsers)

	return nil
}

// EnumerateComputers lists all domain computers
func EnumerateComputers() error {
	output.PrintHeader("Domain Computers")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	filter := "(objectCategory=computer)"
	attributes := []string{
		"sAMAccountName",
		"dNSHostName",
		"operatingSystem",
		"operatingSystemVersion",
		"distinguishedName",
		"servicePrincipalName",
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to enumerate computers: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No computers found")
		return nil
	}

	output.PrintSuccess("Found %d computer(s):", len(result.Entries))
	fmt.Println()

	for _, entry := range result.Entries {
		samAccountName := entry.GetAttributeValue("sAMAccountName")
		dnsName := entry.GetAttributeValue("dNSHostName")
		os := entry.GetAttributeValue("operatingSystem")
		osVer := entry.GetAttributeValue("operatingSystemVersion")

		// Resolve IP
		ip := resolveHostname(dnsName)

		fmt.Printf("    [Computer] %s\n", samAccountName)
		if dnsName != "" {
			fmt.Printf("               DNS: %s\n", dnsName)
		}
		if ip != "" {
			fmt.Printf("               IP: %s\n", ip)
		}
		if os != "" {
			output.PrintVerbose("               OS: %s %s", os, osVer)
		}
		fmt.Println()
	}

	return nil
}

// EnumerateDomainTrusts lists domain trust relationships
func EnumerateDomainTrusts() error {
	output.PrintHeader("Domain Trusts")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	filter := "(objectClass=trustedDomain)"
	attributes := []string{
		"name",
		"trustDirection",
		"trustType",
		"trustAttributes",
		"flatName",
	}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to enumerate trusts: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintInfo("No domain trusts found")
		return nil
	}

	output.PrintSuccess("Found %d trust(s):", len(result.Entries))
	fmt.Println()

	for _, entry := range result.Entries {
		name := entry.GetAttributeValue("name")
		direction := entry.GetAttributeValue("trustDirection")
		trustType := entry.GetAttributeValue("trustType")

		fmt.Printf("    [Trust] %s\n", name)
		fmt.Printf("            Direction: %s\n", getTrustDirection(direction))
		fmt.Printf("            Type: %s\n", getTrustType(trustType))
		fmt.Println()
	}

	return nil
}

// Helper functions

func getFunctionalLevelName(level string) string {
	switch level {
	case "0":
		return "Windows 2000"
	case "1":
		return "Windows Server 2003 Interim"
	case "2":
		return "Windows Server 2003"
	case "3":
		return "Windows Server 2008"
	case "4":
		return "Windows Server 2008 R2"
	case "5":
		return "Windows Server 2012"
	case "6":
		return "Windows Server 2012 R2"
	case "7":
		return "Windows Server 2016"
	default:
		return fmt.Sprintf("Unknown (%s)", level)
	}
}

func getForestRoot(ctx *auth.Context) string {
	// Extract forest from domain
	parts := strings.Split(ctx.Domain, ".")
	if len(parts) > 1 {
		return ctx.Domain
	}
	return "Unknown"
}

func resolveHostname(hostname string) string {
	if hostname == "" {
		return ""
	}

	addrs, err := net.LookupHost(hostname)
	if err != nil {
		return ""
	}

	if len(addrs) > 0 {
		return addrs[0]
	}

	return ""
}

func parseUAC(uacStr string) int {
	var uac int
	fmt.Sscanf(uacStr, "%d", &uac)
	return uac
}

func getTrustDirection(direction string) string {
	switch direction {
	case "0":
		return "Disabled"
	case "1":
		return "Inbound"
	case "2":
		return "Outbound"
	case "3":
		return "Bidirectional"
	default:
		return fmt.Sprintf("Unknown (%s)", direction)
	}
}

func getTrustType(trustType string) string {
	switch trustType {
	case "1":
		return "Downlevel (Windows NT)"
	case "2":
		return "Uplevel (Active Directory)"
	case "3":
		return "MIT Kerberos"
	case "4":
		return "DCE"
	default:
		return fmt.Sprintf("Unknown (%s)", trustType)
	}
}
