package auth

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/models"
)

// Network timeouts for LDAP operations.
const (
	dialTimeout    = 10 * time.Second
	requestTimeout = 30 * time.Second
)

// Context represents the authentication context
type Context struct {
	Domain           string
	DomainController string
	Username         string
	Password         string
	Hash             string // NT hash (hex) for pass-the-hash
	BaseDN           string
	Conn             *ldap.Conn
	useSSPI          bool // Windows SSPI or Unix GSSAPI
	autoDetected     bool // Whether domain was auto-detected

	tlsMode     string // "auto" (default), "ldaps", "starttls", "plaintext"
	tlsInsecure bool   // skip DC certificate verification
	Secure      bool   // whether the active connection is confidential (TLS)
	Channel     string // human-readable label of the active transport
}

var globalContext *Context

// Initialize initializes the authentication context
func Initialize(config *models.Config) error {
	ctx := &Context{
		Domain:           config.Domain,
		DomainController: config.DomainController,
		Username:         config.Username,
		Password:         config.Password,
		Hash:             config.Hash,
		tlsMode:          config.TLSMode,
		tlsInsecure:      config.TLSInsecure,
	}
	if ctx.tlsMode == "" {
		ctx.tlsMode = "auto"
	}

	// Try platform-specific auto-detection if no credentials provided
	if ctx.Username == "" && ctx.Password == "" && ctx.Hash == "" {
		if err := ctx.platformSpecificInit(); err == nil {
			ctx.autoDetected = true
		}
		// If auto-detection failed, that's OK - will require explicit credentials
	}

	// Build Base DN from domain
	if ctx.Domain != "" {
		parts := strings.Split(ctx.Domain, ".")
		dnParts := make([]string, len(parts))
		for i, part := range parts {
			dnParts[i] = "DC=" + part
		}
		ctx.BaseDN = strings.Join(dnParts, ",")
	}

	globalContext = ctx
	return nil
}

// GetContext returns the global context
func GetContext() *Context {
	return globalContext
}

// Connect establishes an LDAP connection
func (c *Context) Connect() error {
	if c.Conn != nil {
		return nil // Already connected
	}

	// Determine LDAP server
	server := c.DomainController
	if server == "" {
		server = c.Domain
	}

	conn, secure, channel, err := c.dial(server)
	if err != nil {
		return fmt.Errorf("failed to connect to LDAP: %w", err)
	}
	conn.SetTimeout(requestTimeout)
	c.Secure = secure
	c.Channel = channel
	output.PrintVerbose("LDAP transport: %s (confidential=%v)", channel, secure)

	// Try SSPI/GSSAPI first if auto-detected
	if c.autoDetected && c.useSSPI {
		if err := c.trySSPIBindWithConn(conn); err == nil {
			// SSPI bind succeeded
			c.Conn = conn
			return nil
		}
		// SSPI failed, fall through to explicit credentials
	}

	// Bind with credentials
	if c.Hash != "" && c.Username != "" {
		// Pass-the-Hash: NTLM bind with the NT hash. Done over the (preferably
		// LDAPS) channel so subsequent operations stay confidential.
		if err = conn.NTLMBindWithHash(c.Domain, c.Username, c.Hash); err != nil {
			conn.Close()
			return fmt.Errorf("failed to NTLM bind with hash: %w", err)
		}
		output.PrintVerbose("Authenticated via pass-the-hash (NTLM)")
	} else if c.Username != "" && c.Password != "" {
		bindDN := c.Username
		if !strings.Contains(bindDN, "@") && !strings.Contains(bindDN, "\\") {
			bindDN = c.Username + "@" + c.Domain
		}

		err = conn.Bind(bindDN, c.Password)
		if err != nil {
			conn.Close()
			return fmt.Errorf("failed to bind: %w", err)
		}
	} else {
		// Anonymous bind (usually won't work for AD)
		err = conn.UnauthenticatedBind("")
		if err != nil {
			conn.Close()
			return fmt.Errorf("failed to bind anonymously: %w", err)
		}
	}

	c.Conn = conn
	return nil
}

// dial establishes an LDAP transport to the server according to the configured
// TLS mode. Password and key-material writes (unicodePwd,
// msDS-AllowedToActOnBehalfOfOtherIdentity, msDS-KeyCredentialLink) require a
// confidential channel — the DC refuses them over cleartext — so the default
// "auto" mode upgrades to LDAPS, then StartTLS, and only falls back to plaintext
// (read operations only) when the DC offers no TLS at all.
//
// It returns the connection, whether the channel is confidential, and a label.
func (c *Context) dial(server string) (*ldap.Conn, bool, string, error) {
	dialer := &net.Dialer{Timeout: dialTimeout}
	tlsConfig := c.TLSConfig(server)

	switch strings.ToLower(c.tlsMode) {
	case "plaintext", "none", "no-tls":
		conn, err := dialPlain(server, dialer)
		return conn, false, "ldap://389 (plaintext)", err
	case "starttls":
		conn, err := dialStartTLS(server, dialer, tlsConfig)
		return conn, err == nil, "ldap://389+StartTLS", err
	case "ldaps":
		conn, err := dialLDAPS(server, dialer, tlsConfig)
		return conn, err == nil, "ldaps://636", err
	default: // "auto" — prefer confidentiality, degrade gracefully
		if conn, err := dialLDAPS(server, dialer, tlsConfig); err == nil {
			return conn, true, "ldaps://636", nil
		} else {
			output.PrintVerbose("LDAPS (636) unavailable: %v; trying StartTLS", err)
		}
		if conn, err := dialStartTLS(server, dialer, tlsConfig); err == nil {
			return conn, true, "ldap://389+StartTLS", nil
		} else {
			output.PrintVerbose("StartTLS unavailable: %v; falling back to plaintext "+
				"(read-only — the DC will refuse password/key writes)", err)
		}
		conn, err := dialPlain(server, dialer)
		return conn, false, "ldap://389 (plaintext)", err
	}
}

// TLSConfig returns the TLS settings every LDAP connection to server must use,
// so a command that dials on its own still honours --ldap-verify-cert.
func (c *Context) TLSConfig(server string) *tls.Config {
	// #nosec G402 -- AD DCs present self-signed/internal-CA certs; verification
	// is opt-in via --ldap-verify-cert. ServerName is set for when it is on.
	return &tls.Config{
		InsecureSkipVerify: c.tlsInsecure,
		ServerName:         server,
	}
}

// TLSMode returns the configured LDAP transport mode: "auto", "ldaps",
// "starttls" or "plaintext".
func (c *Context) TLSMode() string {
	return strings.ToLower(c.tlsMode)
}

func dialPlain(server string, dialer *net.Dialer) (*ldap.Conn, error) {
	return ldap.DialURL(fmt.Sprintf("ldap://%s:389", server), ldap.DialWithDialer(dialer))
}

func dialLDAPS(server string, dialer *net.Dialer, tlsConfig *tls.Config) (*ldap.Conn, error) {
	return ldap.DialURL(
		fmt.Sprintf("ldaps://%s:636", server),
		ldap.DialWithDialer(dialer),
		ldap.DialWithTLSConfig(tlsConfig),
	)
}

func dialStartTLS(server string, dialer *net.Dialer, tlsConfig *tls.Config) (*ldap.Conn, error) {
	conn, err := ldap.DialURL(fmt.Sprintf("ldap://%s:389", server), ldap.DialWithDialer(dialer))
	if err != nil {
		return nil, err
	}
	if err := conn.StartTLS(tlsConfig); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Close closes the LDAP connection
func (c *Context) Close() {
	if c.Conn != nil {
		c.Conn.Close()
		c.Conn = nil
	}
}

// Search performs an LDAP search
func (c *Context) Search(filter string, attributes []string, baseDN string) (*ldap.SearchResult, error) {
	if c.Conn == nil {
		if err := c.Connect(); err != nil {
			return nil, err
		}
	}

	if baseDN == "" {
		baseDN = c.BaseDN
	}

	searchRequest := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0,
		0,
		false,
		filter,
		attributes,
		nil,
	)

	return c.Conn.Search(searchRequest)
}

// GetDomainUsers retrieves all domain users
func (c *Context) GetDomainUsers() ([]*models.DomainUser, error) {
	filter := "(&(objectClass=user)(objectCategory=person))"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"servicePrincipalName",
		"pwdLastSet",
		"badPwdCount",
		"userAccountControl",
		"objectSid",
	}

	result, err := c.Search(filter, attributes, "")
	if err != nil {
		return nil, err
	}

	users := make([]*models.DomainUser, 0, len(result.Entries))
	for _, entry := range result.Entries {
		user := &models.DomainUser{
			SamAccountName:        entry.GetAttributeValue("sAMAccountName"),
			DistinguishedName:     entry.GetAttributeValue("distinguishedName"),
			ServicePrincipalNames: entry.GetAttributeValues("servicePrincipalName"),
		}
		users = append(users, user)
	}

	return users, nil
}

// GetUsersWithSPN retrieves users with Service Principal Names
func (c *Context) GetUsersWithSPN() ([]*models.DomainUser, error) {
	filter := "(&(objectClass=user)(objectCategory=person)(servicePrincipalName=*))"
	attributes := []string{
		"sAMAccountName",
		"distinguishedName",
		"servicePrincipalName",
		"pwdLastSet",
	}

	result, err := c.Search(filter, attributes, "")
	if err != nil {
		return nil, err
	}

	users := make([]*models.DomainUser, 0, len(result.Entries))
	for _, entry := range result.Entries {
		samAccountName := entry.GetAttributeValue("sAMAccountName")

		// Skip krbtgt
		if strings.EqualFold(samAccountName, "krbtgt") {
			continue
		}

		user := &models.DomainUser{
			SamAccountName:        samAccountName,
			DistinguishedName:     entry.GetAttributeValue("distinguishedName"),
			ServicePrincipalNames: entry.GetAttributeValues("servicePrincipalName"),
		}
		users = append(users, user)
	}

	return users, nil
}
