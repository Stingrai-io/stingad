//go:build windows
// +build windows

package auth

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WindowsSSPIClient implements ldap.GSSAPIClient using Windows SSPI
type WindowsSSPIClient struct {
	credHandle    SecHandle
	ctxHandle     SecHandle
	domain        string
	username      string
	password      string
	serviceName   string
	contextInited bool
	credAcquired  bool
}

// NewWindowsSSPIClient creates a new SSPI-based GSSAPI client
// If username is empty, uses current user's credentials (integrated auth)
func NewWindowsSSPIClient(domain, username, password string) (*WindowsSSPIClient, error) {
	client := &WindowsSSPIClient{
		domain:   domain,
		username: username,
		password: password,
	}

	return client, nil
}

// acquireCredentials acquires SSPI credentials handle
func (w *WindowsSSPIClient) acquireCredentials() error {
	if w.credAcquired {
		return nil
	}

	var packageName *uint16
	var authIdentity uintptr

	// Use "Negotiate" package which prefers Kerberos, falls back to NTLM
	packageName, err := windows.UTF16PtrFromString("Negotiate")
	if err != nil {
		return fmt.Errorf("failed to create package name: %w", err)
	}

	// If username/password provided, use explicit credentials
	// Otherwise use current user's credentials (integrated auth)
	if w.username != "" && w.password != "" {
		// For explicit credentials, we'd need to create SEC_WINNT_AUTH_IDENTITY structure
		// For now, we'll use integrated auth only
		// TODO: Implement explicit credential support
		return fmt.Errorf("explicit credentials not yet supported in SSPI client, use integrated auth")
	}

	var expiry TimeStamp

	// AcquireCredentialsHandle for outbound (client) usage
	ret, _, _ := procAcquireCredentialsHandle.Call(
		0, // NULL principal (use current user)
		uintptr(unsafe.Pointer(packageName)),
		SECPKG_CRED_OUTBOUND, // Outbound credentials
		0,                    // NULL logon ID
		authIdentity,         // NULL auth data (current user)
		0,                    // NULL GetKeyFn
		0,                    // NULL GetKeyArgument
		uintptr(unsafe.Pointer(&w.credHandle)),
		uintptr(unsafe.Pointer(&expiry)),
	)

	if ret != SEC_E_OK {
		return fmt.Errorf("AcquireCredentialsHandle failed: 0x%X", ret)
	}

	w.credAcquired = true
	return nil
}

// InitSecContext initiates or continues the SSPI security context
// This is called by go-ldap's GSSAPIBind to generate auth tokens
func (w *WindowsSSPIClient) InitSecContext(target string, inputToken []byte) (outputToken []byte, needContinue bool, err error) {
	return w.InitSecContextWithOptions(target, inputToken, nil)
}

// InitSecContextWithOptions initiates security context with AP options
func (w *WindowsSSPIClient) InitSecContextWithOptions(target string, inputToken []byte, options []int) (outputToken []byte, needContinue bool, err error) {
	// Acquire credentials if not already done
	if err := w.acquireCredentials(); err != nil {
		return nil, false, fmt.Errorf("failed to acquire credentials: %w", err)
	}

	// Parse target to get SPN (should be like "ldap/dc01.corp.local")
	w.serviceName = target

	// Convert target to UTF16
	targetName, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, false, fmt.Errorf("failed to convert target name: %w", err)
	}

	// Prepare output buffer
	var outBuffer SecBuffer
	outBuffer.BufferType = SECBUFFER_TOKEN
	outBuffer.BufferSize = 0
	outBuffer.Buffer = 0

	outBufferDesc := SecBufferDesc{
		Version:     SECBUFFER_VERSION,
		BufferCount: 1,
		Buffers:     uintptr(unsafe.Pointer(&outBuffer)),
	}

	// Prepare input buffer if we have an input token (continuation)
	var inBufferDesc *SecBufferDesc
	var inBuffer SecBuffer

	if len(inputToken) > 0 {
		inBuffer.BufferType = SECBUFFER_TOKEN
		inBuffer.BufferSize = uint32(len(inputToken))
		inBuffer.Buffer = uintptr(unsafe.Pointer(&inputToken[0]))

		inBufferDesc = &SecBufferDesc{
			Version:     SECBUFFER_VERSION,
			BufferCount: 1,
			Buffers:     uintptr(unsafe.Pointer(&inBuffer)),
		}
	}

	// Context requirements
	contextReq := uint32(ISC_REQ_MUTUAL_AUTH | ISC_REQ_ALLOCATE_MEMORY)

	// Add AP options if provided
	if options != nil {
		// AP options map to ISC_REQ flags
		// For now, we use default flags
		// TODO: Map GSSAPI AP options to ISC_REQ flags
	}

	var contextAttr uint32
	var expiry TimeStamp

	// Determine if this is initial call or continuation
	var ctxHandlePtr uintptr
	if w.contextInited {
		ctxHandlePtr = uintptr(unsafe.Pointer(&w.ctxHandle))
	} else {
		ctxHandlePtr = 0
	}

	var inBufferDescPtr uintptr
	if inBufferDesc != nil {
		inBufferDescPtr = uintptr(unsafe.Pointer(inBufferDesc))
	} else {
		inBufferDescPtr = 0
	}

	// Call InitializeSecurityContext
	ret, _, _ := procInitializeSecurityContext.Call(
		uintptr(unsafe.Pointer(&w.credHandle)),  // Credential handle
		ctxHandlePtr,                            // Context handle (NULL first time)
		uintptr(unsafe.Pointer(targetName)),     // Target SPN
		uintptr(contextReq),                     // Context requirements
		0,                                       // Reserved1
		SECURITY_NATIVE_DREP,                    // Data representation
		inBufferDescPtr,                         // Input buffer (NULL first time)
		0,                                       // Reserved2
		uintptr(unsafe.Pointer(&w.ctxHandle)),   // New context handle
		uintptr(unsafe.Pointer(&outBufferDesc)), // Output buffer
		uintptr(unsafe.Pointer(&contextAttr)),   // Context attributes
		uintptr(unsafe.Pointer(&expiry)),        // Expiry
	)

	w.contextInited = true

	// Check return code
	if ret != SEC_E_OK && ret != SEC_I_CONTINUE_NEEDED && ret != SEC_I_COMPLETE_NEEDED && ret != SEC_I_COMPLETE_AND_CONTINUE {
		return nil, false, fmt.Errorf("InitializeSecurityContext failed: 0x%X", ret)
	}

	// Extract output token
	if outBuffer.Buffer != 0 && outBuffer.BufferSize > 0 {
		// Copy the token data
		outputToken = make([]byte, outBuffer.BufferSize)
		tokenPtr := (*[1 << 30]byte)(unsafe.Pointer(outBuffer.Buffer))
		copy(outputToken, tokenPtr[:outBuffer.BufferSize])

		// Free the buffer allocated by SSPI
		procFreeContextBuffer.Call(outBuffer.Buffer)
	}

	// Determine if we need to continue
	needContinue = (ret == SEC_I_CONTINUE_NEEDED || ret == SEC_I_COMPLETE_AND_CONTINUE)

	return outputToken, needContinue, nil
}

// NegotiateSaslAuth performs final SASL negotiation
// This is called after the security context is established
func (w *WindowsSSPIClient) NegotiateSaslAuth(inputToken []byte, authzid string) ([]byte, error) {
	// For LDAP GSSAPI bind, this is typically a no-op or simple wrap
	// The actual authentication is done via InitSecContext

	// If we have an input token, we might need to process it
	// For now, we'll return empty - the security context is already established

	// In full GSSAPI, this would involve:
	// 1. Unwrapping the server's token
	// 2. Checking security layer negotiation
	// 3. Sending final response

	// For LDAP simple GSSAPI bind without security layers, this is often empty
	return []byte{}, nil
}

// DeleteSecContext cleans up the security context
func (w *WindowsSSPIClient) DeleteSecContext() error {
	var err error

	// Delete security context if initialized
	if w.contextInited {
		ret, _, _ := procDeleteSecurityContext.Call(
			uintptr(unsafe.Pointer(&w.ctxHandle)),
		)
		if ret != SEC_E_OK {
			err = fmt.Errorf("DeleteSecurityContext failed: 0x%X", ret)
		}
		w.contextInited = false
	}

	// Free credentials handle if acquired
	if w.credAcquired {
		ret, _, _ := procFreeCredentialsHandle.Call(
			uintptr(unsafe.Pointer(&w.credHandle)),
		)
		if ret != SEC_E_OK {
			if err != nil {
				err = fmt.Errorf("%w; FreeCredentialsHandle also failed: 0x%X", err, ret)
			} else {
				err = fmt.Errorf("FreeCredentialsHandle failed: 0x%X", ret)
			}
		}
		w.credAcquired = false
	}

	return err
}

// Close is an alias for DeleteSecContext for convenience
func (w *WindowsSSPIClient) Close() error {
	return w.DeleteSecContext()
}

// NewWindowsSSPIClientFromContext creates an SSPI client from an auth Context
func NewWindowsSSPIClientFromContext(ctx *Context) (*WindowsSSPIClient, error) {
	if ctx == nil {
		return nil, fmt.Errorf("context is nil")
	}

	// If no credentials provided, use integrated auth (current user)
	if ctx.Username == "" || ctx.Password == "" {
		// Verify machine is domain-joined for integrated auth
		joined, domain, err := isDomainJoined()
		if err != nil {
			return nil, fmt.Errorf("failed to check domain join status: %w", err)
		}
		if !joined {
			return nil, fmt.Errorf("machine is not domain-joined - use explicit credentials")
		}

		// Get current user for logging
		user, err := getCurrentUser()
		if err == nil {
			// Parse DOMAIN\User to extract domain
			parts := strings.Split(user, "\\")
			if len(parts) == 2 {
				domain = parts[0]
			}
		}

		return NewWindowsSSPIClient(domain, "", "")
	}

	// Use explicit credentials
	return NewWindowsSSPIClient(ctx.Domain, ctx.Username, ctx.Password)
}
