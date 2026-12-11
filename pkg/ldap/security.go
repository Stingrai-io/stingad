package ldap

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// Probe results for the signing and channel-binding checks.
const (
	probeRequired    = "required"
	probeNotRequired = "not required"
	probeUnknown     = "unknown"
	probeSkipped     = "skipped"
)

// Ports the probes dial. Variables so tests can point them at a local listener.
var (
	ldapPort  = 389
	ldapsPort = 636
)

// errNoNTLMCredential means the context holds neither a password nor an NT
// hash, so no NTLM probe bind is possible.
var errNoNTLMCredential = errors.New("no password or NT hash to probe with")

// LDAPSecurityStatus represents LDAP security configuration
type LDAPSecurityStatus struct {
	Server                 string
	Port                   int
	LDAPAvailable          bool
	LDAPSAvailable         bool
	SigningRequired        bool
	ChannelBindingRequired bool
	Signing                string // one of the probe* results
	ChannelBinding         string // one of the probe* results
	Vulnerable             bool   // True if LDAP relay possible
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

	status := checkLDAPSecurity(server, ctx)

	// Display results
	displayLDAPSecurityStatus(status)

	return nil
}

// checkLDAPSecurity runs the port, signing and channel-binding probes.
func checkLDAPSecurity(server string, ctx *auth.Context) *LDAPSecurityStatus {
	status := &LDAPSecurityStatus{
		Server:         server,
		Signing:        probeSkipped,
		ChannelBinding: probeSkipped,
	}

	// Test standard LDAP (389)
	output.PrintVerbose("Testing LDAP (port %d)...", ldapPort)
	status.LDAPAvailable = testLDAPPort(server, ldapPort)
	if status.LDAPAvailable {
		output.PrintVerbose("  ✓ LDAP port %d is accessible", ldapPort)
		status.Signing = testLDAPSigning(server, ctx)
	}

	// Test LDAPS (636)
	output.PrintVerbose("Testing LDAPS (port %d)...", ldapsPort)
	status.LDAPSAvailable = testLDAPPort(server, ldapsPort)
	if status.LDAPSAvailable {
		output.PrintVerbose("  ✓ LDAPS port %d is accessible", ldapsPort)
		output.PrintVerbose("Testing channel binding...")
		status.ChannelBinding = testChannelBinding(server, ctx)
	}

	status.SigningRequired = status.Signing == probeRequired
	status.ChannelBindingRequired = status.ChannelBinding == probeRequired

	// Vulnerable only when the probe showed an unsigned bind is accepted; a
	// skipped or failed probe proves nothing either way.
	status.Vulnerable = status.LDAPAvailable && status.Signing == probeNotRequired
	return status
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

// probeBind authenticates with NTLM, which never puts the password on the
// wire, and asks for neither signing nor channel binding. A simple bind would
// send the password itself, readable on plain LDAP and to whoever holds the
// TLS session on LDAPS, so the probes must never use one.
func probeBind(conn *ldap.Conn, ctx *auth.Context) error {
	switch {
	case ctx.Hash != "" && ctx.Username != "":
		return conn.NTLMBindWithHash(ctx.Domain, ctx.Username, ctx.Hash)
	case ctx.Password != "" && ctx.Username != "":
		return conn.NTLMBind(ctx.Domain, ctx.Username, ctx.Password)
	default:
		return errNoNTLMCredential
	}
}

// testLDAPSigning tests if LDAP signing is required. The test is an unsigned
// bind on plain LDAP, so it is skipped when the operator asked for a TLS-only
// transport.
func testLDAPSigning(server string, ctx *auth.Context) string {
	switch ctx.TLSMode() {
	case "ldaps", "starttls":
		output.PrintWarning("  Signing check skipped: it needs a bind on plain LDAP (port %d), "+
			"and --ldaps/--start-tls asks for TLS only. Run without those flags to test signing; "+
			"the check binds with NTLM, so the password itself is never sent.", ldapPort)
		return probeSkipped
	}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldap://%s", net.JoinHostPort(server, strconv.Itoa(ldapPort))),
		ldap.DialWithDialer(dialer),
	)
	if err != nil {
		output.PrintVerbose("  Failed to connect: %v", err)
		return probeUnknown
	}
	conn.SetTimeout(30 * time.Second)
	defer conn.Close()

	return classifySigningResult(probeBind(conn, ctx))
}

// classifySigningResult reads the outcome of an unsigned NTLM bind on plain LDAP.
func classifySigningResult(err error) string {
	switch {
	case err == nil:
		output.PrintVerbose("  ⚠ Signing NOT required (unsigned NTLM bind succeeded)")
		return probeNotRequired
	case errors.Is(err, errNoNTLMCredential):
		output.PrintWarning("  Signing check skipped: %v", err)
		return probeSkipped
	case ldap.IsErrorWithCode(err, ldap.LDAPResultStrongAuthRequired):
		output.PrintVerbose("  ✓ Signing IS required (StrongAuthRequired error)")
		return probeRequired
	default:
		output.PrintVerbose("  Bind failed, signing requirement unknown: %v", err)
		return probeUnknown
	}
}

// channelBindingRefusal is the SEC_E_BAD_BINDINGS code a DC puts in the bind
// error when it requires a channel-binding token the client did not send.
const channelBindingRefusal = "80090346"

// testChannelBinding tests if LDAP channel binding is required, using the same
// TLS settings as every other LDAP connection (so --ldap-verify-cert holds).
func testChannelBinding(server string, ctx *auth.Context) string {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(
		fmt.Sprintf("ldaps://%s", net.JoinHostPort(server, strconv.Itoa(ldapsPort))),
		ldap.DialWithDialer(dialer),
		ldap.DialWithTLSConfig(ctx.TLSConfig(server)),
	)
	if err != nil {
		output.PrintVerbose("  Failed to connect to LDAPS: %v", err)
		return probeUnknown
	}
	conn.SetTimeout(30 * time.Second)
	defer conn.Close()

	return classifyChannelBindingResult(probeBind(conn, ctx))
}

// classifyChannelBindingResult reads the outcome of an NTLM bind over LDAPS
// sent without a channel-binding token.
func classifyChannelBindingResult(err error) string {
	switch {
	case err == nil:
		output.PrintVerbose("  NTLM bind without channel binding succeeded")
		return probeNotRequired
	case errors.Is(err, errNoNTLMCredential):
		output.PrintWarning("  Channel binding check skipped: %v", err)
		return probeSkipped
	case strings.Contains(strings.ToLower(err.Error()), channelBindingRefusal):
		output.PrintVerbose("  ✓ Channel binding IS required (%s)", channelBindingRefusal)
		return probeRequired
	default:
		output.PrintVerbose("  LDAPS bind failed, channel binding requirement unknown: %v", err)
		return probeUnknown
	}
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
		switch status.Signing {
		case probeRequired:
			output.PrintSuccess("  LDAP Signing:     ✓ REQUIRED")
		case probeNotRequired:
			output.PrintError("  LDAP Signing:     ✗ NOT REQUIRED")
		default:
			output.PrintWarning("  LDAP Signing:     ? %s", strings.ToUpper(status.Signing))
		}
	}

	if status.LDAPSAvailable {
		switch status.ChannelBinding {
		case probeRequired:
			output.PrintSuccess("  Channel Binding:  ✓ REQUIRED")
		case probeNotRequired:
			output.PrintWarning("  Channel Binding:  ⚠ NOT REQUIRED")
		default:
			output.PrintWarning("  Channel Binding:  ? %s", strings.ToUpper(status.ChannelBinding))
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
	} else if status.LDAPAvailable && status.Signing != probeRequired {
		output.PrintWarning("LDAP relay exposure could not be determined (signing check %s).", status.Signing)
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
	} else if !status.LDAPAvailable || status.Signing == probeRequired {
		output.PrintSuccess("Current configuration follows security best practices!")
	}
}
