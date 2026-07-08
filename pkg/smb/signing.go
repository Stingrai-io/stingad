package smb

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/models"
)

// SMBSigningStatus represents the SMB signing configuration
type SMBSigningStatus struct {
	Hostname        string
	IP              string
	SigningEnabled  bool
	SigningRequired bool
	SMBVersion      string
	Vulnerable      bool // True if relay attacks possible
	Error           string
}

// CheckSMBSigning checks SMB signing status on all domain computers
func CheckSMBSigning(target string) error {
	output.PrintHeader("SMB Signing Check")
	output.PrintInfo("Scanning for NTLM relay opportunities...")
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
		computers, err = getComputersFromLDAP(ctx)
		if err != nil {
			return fmt.Errorf("failed to enumerate computers: %v", err)
		}
		output.PrintInfo("Found %d computer(s) to scan", len(computers))
	}

	// Scan computers concurrently
	results := scanComputers(computers)

	// Display results
	displayResults(results)

	return nil
}

// getComputersFromLDAP retrieves computer list from LDAP
func getComputersFromLDAP(ctx *auth.Context) ([]*models.DomainComputer, error) {
	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return nil, fmt.Errorf("failed to connect to LDAP: %v", err)
		}
	}

	// Search for computer objects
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

// scanComputers scans multiple computers concurrently
func scanComputers(computers []*models.DomainComputer) []*SMBSigningStatus {
	var wg sync.WaitGroup
	results := make([]*SMBSigningStatus, 0)
	resultsChan := make(chan *SMBSigningStatus, len(computers))

	// Limit concurrent connections
	semaphore := make(chan struct{}, 10)

	for _, computer := range computers {
		wg.Add(1)
		go func(comp *models.DomainComputer) {
			defer wg.Done()
			semaphore <- struct{}{}        // Acquire
			defer func() { <-semaphore }() // Release

			status := checkSingleHost(comp.DNSHostName)
			resultsChan <- status
		}(computer)
	}

	// Wait for all scans to complete
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Collect results
	for status := range resultsChan {
		results = append(results, status)
	}

	return results
}

// checkSingleHost checks SMB signing on a single host
func checkSingleHost(hostname string) *SMBSigningStatus {
	status := &SMBSigningStatus{
		Hostname: hostname,
	}

	// Resolve hostname to IP
	ips, err := net.LookupIP(hostname)
	if err != nil {
		status.Error = fmt.Sprintf("DNS resolution failed: %v", err)
		return status
	}
	if len(ips) == 0 {
		status.Error = "No IP addresses found"
		return status
	}
	status.IP = ips[0].String()

	// Try SMB2/3 first (port 445)
	signing, required, version, err := probeSMBSigning(status.IP, 445)
	if err != nil {
		status.Error = fmt.Sprintf("SMB probe failed: %v", err)
		return status
	}

	status.SigningEnabled = signing
	status.SigningRequired = required
	status.SMBVersion = version
	status.Vulnerable = !required // Vulnerable if signing is not required

	return status
}

// probeSMBSigning probes SMB signing configuration
func probeSMBSigning(ip string, port int) (enabled bool, required bool, version string, err error) {
	// Connect to SMB port
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, port), 3*time.Second)
	if err != nil {
		return false, false, "", err
	}
	defer conn.Close()

	// Set read deadline
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Send SMB2 Negotiate request
	negotiateReq := buildSMB2NegotiateRequest()
	_, err = conn.Write(negotiateReq)
	if err != nil {
		return false, false, "", fmt.Errorf("failed to send negotiate: %v", err)
	}

	// Read response
	response := make([]byte, 4096)
	n, err := conn.Read(response)
	if err != nil {
		return false, false, "", fmt.Errorf("failed to read response: %v", err)
	}

	// Parse response
	enabled, required, version = parseSMB2NegotiateResponse(response[:n])
	return enabled, required, version, nil
}

// buildSMB2NegotiateRequest builds an SMB2 Negotiate request packet
func buildSMB2NegotiateRequest() []byte {
	// NetBIOS Session Service header (4 bytes)
	packet := []byte{
		0x00, 0x00, 0x00, 0x00, // Length (will be set later)
	}

	// SMB2 Header (64 bytes)
	smbHeader := []byte{
		0xfe, 0x53, 0x4d, 0x42, // Protocol: SMB2 (\xfeSMB)
		0x40, 0x00, // Header length (64)
		0x00, 0x00, // Credit charge
		0x00, 0x00, 0x00, 0x00, // Status
		0x00, 0x00, // Command: Negotiate (0x0000)
		0x00, 0x00, // Credits
		0x00, 0x00, 0x00, 0x00, // Flags
		0x00, 0x00, 0x00, 0x00, // Next Command
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Message ID
		0x00, 0x00, 0x00, 0x00, // Process ID
		0x00, 0x00, 0x00, 0x00, // Tree ID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Session ID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	// SMB2 Negotiate Request (36 bytes)
	negotiateReq := []byte{
		0x24, 0x00, // Structure size (36)
		0x02, 0x00, // Dialect count (2)
		0x00, 0x00, // Security mode (0 = signing not required)
		0x00, 0x00, // Reserved
		0x00, 0x00, 0x00, 0x00, // Capabilities
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Client GUID
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Context offset/count
		// Dialects
		0x02, 0x02, // SMB 2.0.2
		0x10, 0x02, // SMB 2.1
	}

	packet = append(packet, smbHeader...)
	packet = append(packet, negotiateReq...)

	// Set NetBIOS length
	length := len(packet) - 4
	packet[1] = byte((length >> 16) & 0xFF)
	packet[2] = byte((length >> 8) & 0xFF)
	packet[3] = byte(length & 0xFF)

	return packet
}

// parseSMB2NegotiateResponse parses SMB2 Negotiate response
func parseSMB2NegotiateResponse(response []byte) (enabled bool, required bool, version string) {
	// Check minimum length
	if len(response) < 68 {
		return false, false, "Unknown"
	}

	// Check SMB2 magic
	if len(response) >= 8 && response[4] == 0xfe && response[5] == 0x53 {
		version = "SMB2/3"

		// Security mode is at offset 66 (4 NetBIOS + 64 SMB header + 2 structure size)
		if len(response) >= 70 {
			securityMode := response[66]
			enabled = (securityMode & 0x01) != 0  // Bit 0: Signing enabled
			required = (securityMode & 0x02) != 0 // Bit 1: Signing required
		}
	} else if len(response) >= 8 && response[4] == 0xff && response[5] == 0x53 {
		version = "SMB1"
		// SMB1 signing check would be different
		enabled = false
		required = false
	}

	return enabled, required, version
}

// displayResults displays the scan results
func displayResults(results []*SMBSigningStatus) {
	vulnerable := 0
	protected := 0
	errors := 0

	output.Print("")
	output.PrintInfo("Scan Results:")
	output.Print("═══════════════════════════════════════════════════════════")

	// Group by vulnerability status
	var vulnHosts []*SMBSigningStatus
	var protectedHosts []*SMBSigningStatus
	var errorHosts []*SMBSigningStatus

	for _, result := range results {
		if result.Error != "" {
			errorHosts = append(errorHosts, result)
			errors++
		} else if result.Vulnerable {
			vulnHosts = append(vulnHosts, result)
			vulnerable++
		} else {
			protectedHosts = append(protectedHosts, result)
			protected++
		}
	}

	// Display vulnerable hosts (relay targets!)
	if len(vulnHosts) > 0 {
		output.Print("")
		output.PrintError("⚠️  VULNERABLE TO NTLM RELAY (%d hosts)", len(vulnHosts))
		output.PrintWarning("These hosts do NOT require SMB signing - relay attacks possible!")
		output.Print("")

		for _, host := range vulnHosts {
			output.Print("[!] %s (%s)", host.Hostname, host.IP)
			output.PrintVerbose("    Version: %s", host.SMBVersion)
			output.PrintVerbose("    Signing Enabled: %v", host.SigningEnabled)
			output.PrintVerbose("    Signing Required: %v", host.SigningRequired)
		}
	}

	// Display protected hosts
	if len(protectedHosts) > 0 && output.IsVerboseMode() {
		output.Print("")
		output.PrintSuccess("✓ PROTECTED (%d hosts)", len(protectedHosts))
		output.Print("")

		for _, host := range protectedHosts {
			output.PrintVerbose("[+] %s (%s) - Signing Required", host.Hostname, host.IP)
		}
	}

	// Display errors
	if len(errorHosts) > 0 && output.IsVerboseMode() {
		output.Print("")
		output.PrintWarning("⚠ SCAN ERRORS (%d hosts)", len(errorHosts))
		output.Print("")

		for _, host := range errorHosts {
			output.PrintVerbose("[?] %s - %s", host.Hostname, host.Error)
		}
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total Scanned:  %d", len(results))

	if vulnerable > 0 {
		output.PrintError("  Vulnerable:     %d  ← NTLM RELAY TARGETS!", vulnerable)
	} else {
		output.PrintSuccess("  Vulnerable:     %d", vulnerable)
	}

	output.PrintSuccess("  Protected:      %d", protected)

	if errors > 0 {
		output.PrintWarning("  Errors:         %d", errors)
	}

	// Attack guidance
	if vulnerable > 0 {
		output.Print("")
		output.PrintWarning("⚡ EXPLOITATION:")
		output.PrintInfo("Use ntlmrelayx.py to relay authentication:")
		output.Print("  ntlmrelayx.py -tf targets.txt -smb2support")
		output.PrintInfo("Combine with responder or mitm6 for credential capture")
	}
}
