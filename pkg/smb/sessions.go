package smb

import (
	"fmt"
	"strings"
	"sync"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/models"
)

// UserSession represents a user session on a remote computer
type UserSession struct {
	Computer string
	Username string
	SourceIP string
	Time     uint32
	IdleTime uint32
}

// EnumerateSessions enumerates user sessions across domain computers
func EnumerateSessions(target string, filterUser string) error {
	output.PrintHeader("User Session Enumeration")
	output.PrintInfo("Finding active user sessions across the domain...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	var computers []*models.DomainComputer
	var err error

	if target != "" {
		// Single target
		output.PrintVerbose("Checking single target: %s", target)
		computers = []*models.DomainComputer{{SamAccountName: target, DNSHostName: target}}
	} else {
		// Get all domain computers
		output.PrintVerbose("Enumerating domain computers...")
		computers, err = getComputersForSessions(ctx)
		if err != nil {
			return fmt.Errorf("failed to enumerate computers: %v", err)
		}
		output.PrintInfo("Found %d computer(s) to scan", len(computers))
	}

	// Scan computers concurrently
	sessions := scanForSessions(computers, ctx)

	// Filter sessions if requested
	if filterUser != "" {
		filtered := make([]*UserSession, 0)
		filterLower := strings.ToLower(filterUser)
		for _, session := range sessions {
			if strings.Contains(strings.ToLower(session.Username), filterLower) {
				filtered = append(filtered, session)
			}
		}
		sessions = filtered
		output.PrintVerbose("Filtered to %d sessions for user: %s", len(sessions), filterUser)
	}

	// Display results
	displaySessions(sessions, filterUser)

	return nil
}

// getComputersForSessions retrieves computer list from LDAP
func getComputersForSessions(ctx *auth.Context) ([]*models.DomainComputer, error) {
	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return nil, fmt.Errorf("failed to connect to LDAP: %v", err)
		}
	}

	// Search for computer objects (exclude disabled accounts)
	filter := "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
	attributes := []string{"dNSHostName", "sAMAccountName", "operatingSystem"}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return nil, err
	}

	var computers []*models.DomainComputer
	for _, entry := range result.Entries {
		dnsName := entry.GetAttributeValue("dNSHostName")
		samName := entry.GetAttributeValue("sAMAccountName")

		if dnsName != "" {
			computers = append(computers, &models.DomainComputer{
				SamAccountName: samName,
				DNSHostName:    dnsName,
			})
		}
	}

	return computers, nil
}

// scanForSessions scans multiple computers concurrently for sessions
func scanForSessions(computers []*models.DomainComputer, ctx *auth.Context) []*UserSession {
	var wg sync.WaitGroup
	sessions := make([]*UserSession, 0)
	sessionsChan := make(chan []*UserSession, len(computers))

	// Limit concurrent connections
	semaphore := make(chan struct{}, 10)

	for _, computer := range computers {
		wg.Add(1)
		go func(comp *models.DomainComputer) {
			defer wg.Done()
			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			computerSessions := querySessionsSingle(comp.DNSHostName, ctx)
			if len(computerSessions) > 0 {
				sessionsChan <- computerSessions
			}
		}(computer)
	}

	// Wait for all scans to complete
	go func() {
		wg.Wait()
		close(sessionsChan)
	}()

	// Collect results
	for sessionList := range sessionsChan {
		sessions = append(sessions, sessionList...)
	}

	return sessions
}

// querySessionsSingle queries sessions on a single computer
func querySessionsSingle(hostname string, ctx *auth.Context) []*UserSession {
	sessions := make([]*UserSession, 0)

	// Call NetSessionEnum via RPC
	sessionInfos, err := NetSessionEnumRPC(hostname, ctx.Username, ctx.Password, ctx.Hash, ctx.Domain)
	if err != nil {
		// Silently fail for non-accessible hosts
		output.PrintVerbose("Failed to query %s: %v", hostname, err)
		return sessions
	}

	// Convert to UserSession format
	for _, info := range sessionInfos {
		sessions = append(sessions, &UserSession{
			Computer: hostname,
			Username: info.UserName,
			SourceIP: info.ClientName,
			Time:     info.Time,
			IdleTime: info.IdleTime,
		})
	}

	return sessions
}

// displaySessions displays the enumerated sessions
func displaySessions(sessions []*UserSession, filterUser string) {
	output.Print("")
	if len(sessions) == 0 {
		if filterUser != "" {
			output.PrintWarning("No sessions found for user: %s", filterUser)
		} else {
			output.PrintWarning("No sessions found")
		}
		output.PrintInfo("This may be due to:")
		output.Print("  - Insufficient privileges (need admin rights on targets)")
		output.Print("  - Firewall blocking SMB/RPC access")
		output.Print("  - No active sessions on scanned computers")
		return
	}

	output.PrintSuccess("Found %d active session(s)", len(sessions))
	output.Print("")

	// Group by computer
	computerSessions := make(map[string][]*UserSession)
	for _, session := range sessions {
		computerSessions[session.Computer] = append(computerSessions[session.Computer], session)
	}

	// Display grouped by computer
	for computer, compSessions := range computerSessions {
		output.PrintInfo("Computer: %s", computer)
		for _, session := range compSessions {
			output.Print("  [+] %s", session.Username)
			if session.SourceIP != "" {
				output.PrintVerbose("      Source IP: %s", session.SourceIP)
			}
			if session.Time > 0 {
				output.PrintVerbose("      Session Time: %d seconds", session.Time)
			}
			if session.IdleTime > 0 {
				output.PrintVerbose("      Idle Time: %d seconds", session.IdleTime)
			}
		}
		output.Print("")
	}

	// Summary
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total Sessions:     %d", len(sessions))
	output.Print("  Computers:          %d", len(computerSessions))

	// Highlight privileged users
	privilegedCount := 0
	for _, session := range sessions {
		username := strings.ToLower(session.Username)
		if strings.Contains(username, "admin") ||
			strings.Contains(username, "svc") ||
			strings.Contains(username, "service") {
			privilegedCount++
		}
	}

	if privilegedCount > 0 {
		output.PrintWarning("  Privileged Users:   %d  ← Potential targets!", privilegedCount)
	}

	// Attack guidance
	if len(sessions) > 0 {
		output.Print("")
		output.PrintInfo("LATERAL MOVEMENT:")
		output.Print("Use sessions to identify targets for:")
		output.Print("  - Pass-the-Hash attacks")
		output.Print("  - Token impersonation")
		output.Print("  - Credential harvesting (Mimikatz)")
		output.PrintInfo("Find Domain Admin sessions for privilege escalation paths")
	}
}
