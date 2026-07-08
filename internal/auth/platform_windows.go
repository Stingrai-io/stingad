//go:build windows
// +build windows

package auth

import (
	"encoding/asn1"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	secur32DLL = windows.NewLazySystemDLL("secur32.dll")
	netapi32   = windows.NewLazySystemDLL("netapi32.dll")

	procAcquireCredentialsHandle  = secur32DLL.NewProc("AcquireCredentialsHandleW")
	procInitializeSecurityContext = secur32DLL.NewProc("InitializeSecurityContextW")
	procDeleteSecurityContext     = secur32DLL.NewProc("DeleteSecurityContext")
	procFreeCredentialsHandle     = secur32DLL.NewProc("FreeCredentialsHandle")
	procFreeContextBuffer         = secur32DLL.NewProc("FreeContextBuffer")
	procNetGetJoinInformation     = netapi32.NewProc("NetGetJoinInformation")
	procNetApiBufferFree          = netapi32.NewProc("NetApiBufferFree")
)

// SSPI constants
const (
	SECPKG_CRED_OUTBOUND        = 0x00000002
	ISC_REQ_MUTUAL_AUTH         = 0x00000002
	ISC_REQ_CONFIDENTIALITY     = 0x00000010
	ISC_REQ_ALLOCATE_MEMORY     = 0x00000100
	SECURITY_NATIVE_DREP        = 0x00000010
	SECBUFFER_VERSION           = 0
	SECBUFFER_TOKEN             = 2
	SEC_E_OK                    = 0
	SEC_I_CONTINUE_NEEDED       = 0x00090312
	SEC_I_COMPLETE_NEEDED       = 0x00090313
	SEC_I_COMPLETE_AND_CONTINUE = 0x00090314
	NetSetupDomainName          = 3
)

type SecHandle struct {
	Lower uintptr
	Upper uintptr
}

type SecBuffer struct {
	BufferSize uint32
	BufferType uint32
	Buffer     uintptr
}

type SecBufferDesc struct {
	Version     uint32
	BufferCount uint32
	Buffers     uintptr
}

type TimeStamp struct {
	LowPart  uint32
	HighPart int32
}

// isDomainJoined checks if the Windows machine is domain-joined
func isDomainJoined() (bool, string, error) {
	var buffer *uint16
	var bufferType uint32

	ret, _, _ := procNetGetJoinInformation.Call(
		0, // NULL for local computer
		uintptr(unsafe.Pointer(&buffer)),
		uintptr(unsafe.Pointer(&bufferType)),
	)

	if ret != 0 {
		return false, "", fmt.Errorf("NetGetJoinInformation failed: %d", ret)
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buffer)))

	if bufferType == NetSetupDomainName {
		domain := windows.UTF16PtrToString(buffer)
		return true, domain, nil
	}

	return false, "", nil
}

// getCurrentUser returns the current Windows user in DOMAIN\Username format
func getCurrentUser() (string, error) {
	var size uint32 = 256
	buffer := make([]uint16, size)

	err := windows.GetUserNameEx(windows.NameSamCompatible, &buffer[0], &size)
	if err != nil {
		return "", fmt.Errorf("failed to get username: %v", err)
	}

	return windows.UTF16ToString(buffer), nil
}

// autoDetectDomain tries to detect domain information automatically
func (c *Context) autoDetectDomain() error {
	joined, domain, err := isDomainJoined()
	if err != nil {
		return fmt.Errorf("failed to check domain join status: %v", err)
	}

	if !joined {
		return fmt.Errorf("machine is not domain-joined")
	}

	// Get current user
	user, err := getCurrentUser()
	if err != nil {
		return fmt.Errorf("failed to get current user: %v", err)
	}

	c.Domain = domain
	c.Username = user
	c.useSSPI = true

	return nil
}

// performSASLBind performs an LDAP SASL bind with the provided token
func (c *Context) performSASLBind(token []byte) error {
	if c.Conn == nil {
		return fmt.Errorf("no LDAP connection")
	}

	// IMPORTANT: The go-ldap library doesn't expose low-level SASL bind APIs
	// We have the SSPI token, but can't easily send it via standard go-ldap

	// Options:
	// 1. Use go-ldap's ExternalBind (if available) - but it might not support SPNEGO
	// 2. Fork go-ldap to add SSPI support
	// 3. Use a different LDAP library
	// 4. Implement raw LDAP protocol (complex)

	// For now, we'll return an informative error
	// This code path shows SSPI is working (token generated successfully)
	// but needs go-ldap library enhancement or alternative approach

	_ = token        // Use the token variable
	_ = asn1.Marshal // Use the asn1 import

	return fmt.Errorf("SSPI token generated successfully (%d bytes), but go-ldap doesn't support SASL SPNEGO bind yet - use explicit credentials for now", len(token))
}

// platformSpecificInit performs Windows-specific initialization
func (c *Context) platformSpecificInit() error {
	// Try to auto-detect domain
	if c.Domain == "" && c.Username == "" {
		if err := c.autoDetectDomain(); err == nil {
			// Successfully detected domain
			return nil
		}
	}
	return nil
}

// hasKerberosTicket checks if current user has a Kerberos ticket (Windows)
func hasKerberosTicket() bool {
	// On Windows, if domain-joined, user always has ticket via SSPI
	joined, _, _ := isDomainJoined()
	return joined
}
