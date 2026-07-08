package ldap

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// LDAPSecurityStatus represents LDAP security configuration
type LDAPSecurityStatus struct {
	Server                 string
	Port                   int
	LDAPAvailable          bool
	LDAPSAvailable         bool
	SigningRequired        bool
	ChannelBindingRequired bool
	Vulnerable             bool // True if LDAP relay possible
	Error                  string
}

// CheckLDAPSigning checks LDAP signing configuration
func CheckLDAPSigning() error {
	output.PrintHeader("LDAP Signing & Channel Binding Check")
	output.PrintInfo("Checking LDAP security configuration...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	// Get domain controller
	server := ctx.DomainController
	if server == "" {
		server = ctx.Domain
	}

	output.PrintVerbose("Testing LDAP server: %s", server)

	// Test LDAP configurations
	status := &LDAPSecurityStatus{
		Server: server,
	}

	// Test standard LDAP (389)
	output.PrintVerbose("Testing LDAP (port 389)...")
	status.LDAPAvailable = testLDAPPort(server, 389)
	if status.LDAPAvailable {
		output.PrintVerbose("  ✓ LDAP port 389 is accessible")
		status.SigningRequired = testLDAPSigning(server, ctx)
	}

	// Test LDAPS (636)
	output.PrintVerbose("Testing LDAPS (port 636)...")
	status.LDAPSAvailable = testLDAPPort(server, 636)
	if status.LDAPSAvailable {
		output.PrintVerbose("  ✓ LDAPS port 636 is accessible")
	}

	// Test channel binding (requires LDAPS)
	if status.LDAPSAvailable {
		output.PrintVerbose("Testing channel binding...")
		status.ChannelBindingRequired = testChannelBinding(server, ctx)
	}

	// Determine vulnerability
	// Vulnerable if: LDAP available AND signing not required
	status.Vulnerable = status.LDAPAvailable && !status.SigningRequired

	// Display results
	displayLDAPSecurityStatus(status)

	return nil
}

// testLDAPPort tests if an LDAP port is accessible
func testLDAPPort(server string, port int) bool {
	timeout := 3 * time.Second
	address := net.JoinHostPort(server, strconv.Itoa(port))

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// testLDAPSigning tests if LDAP signing is required
func testLDAPSigning(server string, ctx *auth.Context) bool {
	// Try to bind without signing
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldap://%s:389", server),
		ldap.DialWithDialer(dialer),
	)
	if err != nil {
		output.PrintVerbose("  Failed to connect: %v", err)
		return false
	}
	conn.SetTimeout(30 * time.Second)
	defer conn.Close()

	// Try simple bind (no signing)
	bindDN := ctx.Username + "@" + ctx.Domain
	err = conn.Bind(bindDN, ctx.Password)

	if err != nil {
		// If bind fails, signing might be required
		if ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired) {
			output.PrintVerbose("  ✓ Signing IS required (StrongAuthRequired error)")
			return true
		}
		output.PrintVerbose("  Bind failed with error: %v", err)
		return false
	}

	// Bind succeeded without signing
	output.PrintVerbose("  ⚠ Signing NOT required (simple bind succeeded)")
	return false
}

// testChannelBinding tests if LDAP channel binding is required
func testChannelBinding(server string, ctx *auth.Context) bool {
	// Connect via LDAPS
	tlsConfig := &tls.Config{
		InsecureSkipVerify: true, // For testing purposes
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s:636", server),
		ldap.DialWithDialer(dialer),
		ldap.DialWithTLSConfig(tlsConfig),
	)
	if err != nil {
		output.PrintVerbose("  Failed to connect to LDAPS: %v", err)
		return false
	}
	conn.SetTimeout(30 * time.Second)
	defer conn.Close()

	// Try to bind
	bindDN := ctx.Username + "@" + ctx.Domain
	err = conn.Bind(bindDN, ctx.Password)

	if err != nil {
		// Channel binding errors would appear here
		output.PrintVerbose("  LDAPS bind error: %v", err)
		return true // Assume required if bind fails
	}

	output.PrintVerbose("  ✓ LDAPS bind succeeded")
	return false // Not required if simple bind works
}

// displayLDAPSecurityStatus displays the LDAP security assessment
func displayLDAPSecurityStatus(status *LDAPSecurityStatus) {
	output.Print("")
	output.PrintInfo("LDAP Security Assessment:")
	output.Print("═══════════════════════════════════════════════════════════")

	// Server info
	output.PrintInfo("Server: %s", status.Server)
	output.Print("")

	// Port availability
	output.PrintInfo("Port Availability:")
	if status.LDAPAvailable {
		output.PrintSuccess("  LDAP (389):  ✓ Accessible")
	} else {
		output.Print("  LDAP (389):  ✗ Not accessible")
	}

	if status.LDAPSAvailable {
		output.PrintSuccess("  LDAPS (636): ✓ Accessible")
	} else {
		output.Print("  LDAPS (636): ✗ Not accessible")
	}
	output.Print("")

	// Security configuration
	output.PrintInfo("Security Configuration:")

	if status.LDAPAvailable {
		if status.SigningRequired {
			output.PrintSuccess("  LDAP Signing:     ✓ REQUIRED")
		} else {
			output.PrintError("  LDAP Signing:     ✗ NOT REQUIRED")
		}
	}

	if status.LDAPSAvailable {
		if status.ChannelBindingRequired {
			output.PrintSuccess("  Channel Binding:  ✓ REQUIRED")
		} else {
			output.PrintWarning("  Channel Binding:  ⚠ NOT REQUIRED")
		}
	}

	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")

	// Vulnerability assessment
	if status.Vulnerable {
		output.PrintError("⚠️  VULNERABLE TO LDAP RELAY ATTACKS!")
		output.Print("")
		output.PrintWarning("LDAP signing is NOT required - relay attacks are possible!")
		output.Print("")
		output.PrintInfo("Attack Scenario:")
		output.Print("  1. Attacker intercepts NTLM authentication")
		output.Print("  2. Relay credentials to LDAP service")
		output.Print("  3. Perform privileged LDAP operations")
		output.Print("  4. Potentially: Add user to Domain Admins, configure RBCD, etc.")
		output.Print("")
		output.PrintWarning("⚡ EXPLOITATION:")
		output.PrintInfo("Use ntlmrelayx for LDAP relay:")
		output.Print("  ntlmrelayx.py -t ldap://%s --escalate-user <username>", status.Server)
		output.Print("  ntlmrelayx.py -t ldap://%s --delegate-access", status.Server)
		output.PrintInfo("Combine with:")
		output.Print("  - Responder for LLMNR/NBT-NS poisoning")
		output.Print("  - mitm6 for DHCPv6 + DNS poisoning")
		output.Print("  - Coercion techniques (PetitPotam, PrinterBug)")
	} else {
		output.PrintSuccess("✓ LDAP RELAY PROTECTION ENABLED")
		output.Print("")
		if status.SigningRequired {
			output.PrintSuccess("LDAP signing is required - relay attacks mitigated!")
		}
		if status.ChannelBindingRequired {
			output.PrintSuccess("Channel binding is required - additional protection!")
		}
	}

	output.Print("")
	output.PrintInfo("REMEDIATION:")
	if status.Vulnerable {
		output.PrintWarning("Enable LDAP signing via Group Policy:")
		output.Print("  Computer Configuration → Policies → Windows Settings")
		output.Print("  → Security Settings → Local Policies → Security Options")
		output.Print("  → 'Domain controller: LDAP server signing requirements'")
		output.Print("  → Set to: 'Require signing'")
	} else {
		output.PrintSuccess("Current configuration follows security best practices!")
	}
}
