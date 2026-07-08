//go:build windows && !cgo
// +build windows,!cgo

package auth

import "fmt"

// trySSPIBindCGo stub for non-CGo builds
func (c *Context) trySSPIBindCGo() error {
	return fmt.Errorf("CGo not enabled - rebuild with CGo for SSPI auto-authentication")
}
