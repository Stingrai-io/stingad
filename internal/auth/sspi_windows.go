//go:build windows && cgo
// +build windows,cgo

package auth

/*
#cgo LDFLAGS: -lwldap32

#include <windows.h>
#include <winldap.h>
#include <winber.h>

// Helper function to perform SSPI bind. Returns the winldap ULONG result code
// so the Go side can keep a single C.ULONG type across ldap_set_option / bind /
// ldap_err2string (mixing C.int and C.ULONG fails to compile under CGO).
ULONG sspi_bind(LDAP* ld) {
    // Use ldap_bind_s with current credentials (NULL = use current user's token)
    ULONG result = ldap_bind_s(ld, NULL, NULL, LDAP_AUTH_NEGOTIATE);
    return result;
}
*/
import "C"
import (
	"fmt"
	"unsafe"
)

// sspiBindWithCGo performs LDAP bind using Windows LDAP APIs and SSPI
func (c *Context) sspiBindWithCGo() error {
	if c.Conn == nil {
		return fmt.Errorf("no LDAP connection")
	}

	// Get server address
	server := c.DomainController
	if server == "" {
		server = c.Domain
	}

	// Convert server string to C string
	cServer := C.CString(server)
	defer C.free(unsafe.Pointer(cServer))

	// Initialize LDAP connection
	var cLdap *C.LDAP
	cLdap = C.ldap_init(cServer, 389)
	if cLdap == nil {
		return fmt.Errorf("ldap_init failed")
	}
	defer C.ldap_unbind(cLdap)

	// Set LDAP version to 3
	version := C.ULONG(C.LDAP_VERSION3)
	result := C.ldap_set_option(cLdap, C.LDAP_OPT_PROTOCOL_VERSION, unsafe.Pointer(&version))
	if result != C.LDAP_SUCCESS {
		return fmt.Errorf("failed to set LDAP version: %d", result)
	}

	// Perform SSPI bind (uses current user's credentials automatically)
	result = C.sspi_bind(cLdap)
	if result != C.LDAP_SUCCESS {
		errMsg := C.GoString(C.ldap_err2string(result))
		return fmt.Errorf("SSPI bind failed: %s (code: %d)", errMsg, result)
	}

	// SSPI bind succeeded!
	// Note: We now have a CGo LDAP connection (cLdap)
	// But our Context expects a go-ldap connection
	// We'll need to use this CGo connection for operations
	// Or establish a new go-ldap connection with explicit creds after verifying SSPI works

	return nil
}

// trySSPIBindCGo attempts SSPI bind using CGo and Windows LDAP APIs
func (c *Context) trySSPIBindCGo() error {
	// This uses native Windows LDAP APIs with SSPI
	return c.sspiBindWithCGo()
}
