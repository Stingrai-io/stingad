//go:build !windows
// +build !windows

package auth

import (
	"fmt"
	"os"
)

// isDomainJoined checks if the Unix/Linux machine is domain-joined (via Kerberos)
func isDomainJoined() (bool, string, error) {
	// Check for Kerberos configuration
	if _, err := os.Stat("/etc/krb5.conf"); err == nil {
		// TODO: Parse krb5.conf to get default realm
		return true, "", nil
	}
	return false, "", nil
}

// getCurrentUser returns the current Unix user
func getCurrentUser() (string, error) {
	user := os.Getenv("USER")
	if user == "" {
		return "", fmt.Errorf("USER environment variable not set")
	}
	return user, nil
}

// autoDetectDomain tries to detect domain information automatically
func (c *Context) autoDetectDomain() error {
	// Check for Kerberos ticket cache
	uid := os.Getuid()
	ticketCache := fmt.Sprintf("/tmp/krb5cc_%d", uid)

	if _, err := os.Stat(ticketCache); err == nil {
		// Has Kerberos ticket
		// TODO: Parse ticket to get realm/domain
		c.useSSPI = false // Use Kerberos instead
		return nil
	}

	return fmt.Errorf("no Kerberos ticket found (run 'kinit' first)")
}

// trySSPIBind attempts GSSAPI bind on Unix (not SSPI, that's Windows-only)
func (c *Context) trySSPIBind() error {
	// On Unix, we don't use SSPI
	// This will be implemented later with GSSAPI
	return fmt.Errorf("automatic Kerberos auth not yet implemented on Unix, use explicit credentials")
}

// platformSpecificInit performs Unix-specific initialization
func (c *Context) platformSpecificInit() error {
	// Try to detect Kerberos setup
	if c.Domain == "" && c.Username == "" {
		if err := c.autoDetectDomain(); err == nil {
			// Successfully detected
			return nil
		}
	}
	return nil
}

// hasKerberosTicket checks if current user has a Kerberos ticket (Unix)
func hasKerberosTicket() bool {
	uid := os.Getuid()
	ticketCache := fmt.Sprintf("/tmp/krb5cc_%d", uid)
	_, err := os.Stat(ticketCache)
	return err == nil
}
