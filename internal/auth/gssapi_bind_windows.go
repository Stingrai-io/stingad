//go:build windows
// +build windows

package auth

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// tryGSSAPIBind attempts LDAP bind using Windows SSPI via GSSAPI
func (c *Context) tryGSSAPIBind(conn *ldap.Conn) error {
	// Create Windows SSPI client
	sspiClient, err := NewWindowsSSPIClientFromContext(c)
	if err != nil {
		return fmt.Errorf("failed to create SSPI client: %w", err)
	}
	defer sspiClient.Close()

	// Determine service principal name (SPN)
	server := c.DomainController
	if server == "" {
		server = c.Domain
	}

	// Build SPN: ldap/hostname
	// If server is a FQDN, use it directly
	// Otherwise append domain
	var spn string
	if strings.Contains(server, ".") {
		spn = "ldap/" + server
	} else {
		spn = "ldap/" + server + "." + c.Domain
	}

	// Perform GSSAPI bind
	err = conn.GSSAPIBind(sspiClient, spn, "")
	if err != nil {
		return fmt.Errorf("GSSAPI bind failed: %w", err)
	}

	return nil
}

// trySSPIBind attempts to bind using Windows SSPI
// This is called from ldap.go Connect() when integrated auth is detected
func (c *Context) trySSPIBind() error {
	if !c.useSSPI {
		return fmt.Errorf("SSPI not enabled")
	}

	// On Windows, we now use GSSAPI bind with Windows SSPI client
	// The connection is already established in Connect(), we just need to bind

	// Note: This function is called from ldap.go after the connection is created
	// but before it's assigned to c.Conn. We don't have access to the conn here.
	// We need to refactor this to pass the connection.

	// For now, return success and let the actual bind happen in trySSPIBindWithConn
	return nil
}

// trySSPIBindWithConn performs SSPI/GSSAPI bind on an existing connection
func (c *Context) trySSPIBindWithConn(conn *ldap.Conn) error {
	if !c.useSSPI {
		return fmt.Errorf("SSPI not enabled")
	}

	// Use GSSAPI bind with Windows SSPI
	if runtime.GOOS == "windows" {
		return c.tryGSSAPIBind(conn)
	}

	// On Unix, fall back to explicit credentials for now
	return fmt.Errorf("Unix GSSAPI not yet implemented - use explicit credentials")
}
