package smb

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/hirochachacha/go-smb2"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// ShareInfo contains information about a discovered share
type ShareInfo struct {
	Host      string
	ShareName string
	ShareType string
	Readable  bool
	Comment   string
}

// FindShares enumerates shares across all domain computers or a specific target
func FindShares(targetHost string) error {
	output.PrintHeader("Network Share Enumeration")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	var hosts []string

	if targetHost != "" {
		// Single target
		hosts = []string{targetHost}
		output.PrintInfo("Target: %s\n", targetHost)
	} else {
		// Get all computers from AD
		output.PrintInfo("Enumerating domain computers...")

		filter := "(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" // Enabled computers only
		attributes := []string{"dNSHostName", "sAMAccountName"}

		result, err := ctx.Search(filter, attributes, "")
		if err != nil {
			return fmt.Errorf("failed to enumerate computers: %w", err)
		}

		for _, entry := range result.Entries {
			dnsName := entry.GetAttributeValue("dNSHostName")
			if dnsName != "" {
				hosts = append(hosts, dnsName)
			} else {
				// Fallback to samAccountName
				samName := entry.GetAttributeValue("sAMAccountName")
				if samName != "" {
					// Remove $ from computer name
					computerName := strings.TrimSuffix(samName, "$")
					hosts = append(hosts, computerName+"."+ctx.Domain)
				}
			}
		}

		output.PrintSuccess("Found %d computer(s)\n", len(hosts))
	}

	if len(hosts) == 0 {
		output.PrintWarning("No hosts to scan")
		return nil
	}

	// Enumerate shares concurrently
	output.PrintInfo("Enumerating shares (this may take a while)...\n")

	var allShares []ShareInfo
	var mu sync.Mutex
	var wg sync.WaitGroup

	// Use a semaphore to limit concurrent connections
	semaphore := make(chan struct{}, 10)

	for _, host := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()

			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			shares := enumerateHostShares(h, ctx)
			if len(shares) > 0 {
				mu.Lock()
				allShares = append(allShares, shares...)
				mu.Unlock()

				output.PrintSuccess("[%s] Found %d share(s)", h, len(shares))
			}
		}(host)
	}

	wg.Wait()

	// Display results
	if len(allShares) == 0 {
		output.PrintWarning("\nNo accessible shares found")
		return nil
	}

	output.PrintHeader("Discovered Shares")
	fmt.Printf("Total: %d shares across %d hosts\n\n", len(allShares), countUniqueHosts(allShares))

	// Group by host
	sharesByHost := make(map[string][]ShareInfo)
	for _, share := range allShares {
		sharesByHost[share.Host] = append(sharesByHost[share.Host], share)
	}

	// Display organized by host
	for host, shares := range sharesByHost {
		fmt.Printf("\n[%s]\n", host)
		for _, share := range shares {
			access := "❌"
			if share.Readable {
				access = "✅"
			}

			comment := ""
			if share.Comment != "" {
				comment = fmt.Sprintf(" (%s)", share.Comment)
			}

			fmt.Printf("  %s \\\\%s\\%s%s\n", access, host, share.ShareName, comment)
		}
	}

	// Show interesting shares
	showInterestingShares(allShares)

	return nil
}

// enumerateHostShares enumerates shares on a single host
func enumerateHostShares(host string, ctx *auth.Context) []ShareInfo {
	var shares []ShareInfo

	// Try to connect to SMB
	conn, err := net.DialTimeout("tcp", host+":445", 3*time.Second)
	if err != nil {
		output.PrintVerbose("[%s] Connection failed: %v", host, err)
		return shares
	}
	defer conn.Close()

	// Prepare credentials
	username := ctx.Username
	domain := ctx.Domain

	// If domain is specified, use DOMAIN\username format
	if domain != "" {
		username = domain + "\\" + username
	}

	// Create SMB session (pass-the-hash when ctx.Hash is set)
	d := &smb2.Dialer{
		Initiator: newNTLMInitiator(username, ctx.Password, ctx.Hash, domain),
	}

	session, err := d.Dial(conn)
	if err != nil {
		output.PrintVerbose("[%s] SMB auth failed: %v", host, err)
		return shares
	}
	defer session.Logoff()

	// List shares
	shareNames, err := session.ListSharenames()
	if err != nil {
		output.PrintVerbose("[%s] Failed to list shares: %v", host, err)
		return shares
	}

	// Test access to each share
	for _, shareName := range shareNames {
		// Skip administrative shares unless explicitly requested
		if strings.HasSuffix(shareName, "$") && shareName != "C$" && shareName != "ADMIN$" {
			continue
		}

		shareInfo := ShareInfo{
			Host:      host,
			ShareName: shareName,
			ShareType: getShareType(shareName),
			Readable:  false,
		}

		// Test if we can read the share
		share, err := session.Mount(shareName)
		if err == nil {
			shareInfo.Readable = true
			share.Umount()
		}

		shares = append(shares, shareInfo)
	}

	return shares
}

// getShareType determines the type of share
func getShareType(shareName string) string {
	switch {
	case shareName == "SYSVOL":
		return "SYSVOL"
	case shareName == "NETLOGON":
		return "NETLOGON"
	case shareName == "IPC$":
		return "IPC"
	case strings.HasSuffix(shareName, "$"):
		return "Admin"
	default:
		return "Standard"
	}
}

// countUniqueHosts counts unique hosts in shares
func countUniqueHosts(shares []ShareInfo) int {
	hosts := make(map[string]bool)
	for _, share := range shares {
		hosts[share.Host] = true
	}
	return len(hosts)
}

// showInterestingShares highlights potentially interesting shares
func showInterestingShares(shares []ShareInfo) {
	interesting := []ShareInfo{}

	for _, share := range shares {
		if !share.Readable {
			continue
		}

		// Interesting shares: SYSVOL, NETLOGON, C$, non-default shares
		if share.ShareType == "SYSVOL" || share.ShareType == "NETLOGON" ||
			share.ShareName == "C$" || share.ShareType == "Standard" {
			interesting = append(interesting, share)
		}
	}

	if len(interesting) > 0 {
		output.PrintHeader("Interesting Readable Shares")

		for _, share := range interesting {
			reason := ""
			switch {
			case share.ShareType == "SYSVOL":
				reason = "May contain GPO files, scripts"
			case share.ShareType == "NETLOGON":
				reason = "May contain logon scripts, configs"
			case share.ShareName == "C$":
				reason = "Administrative access to C: drive"
			case share.ShareType == "Standard":
				reason = "Custom share - check for sensitive files"
			}

			fmt.Printf("  ✅ \\\\%s\\%s - %s\n", share.Host, share.ShareName, reason)
		}
	}
}
