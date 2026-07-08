//go:build !windows
// +build !windows

package auth

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

// trySSPIBindWithConn stub for Unix systems
// TODO: Implement GSSAPI bind using gokrb5 on Unix
func (c *Context) trySSPIBindWithConn(conn *ldap.Conn) error {
	return fmt.Errorf("Unix GSSAPI not yet implemented - use explicit credentials")
}
