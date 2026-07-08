package models

import "time"

// DomainUser represents an Active Directory user
type DomainUser struct {
	SamAccountName        string
	DistinguishedName     string
	ServicePrincipalNames []string
	PasswordLastSet       time.Time
	BadPwdCount           int
	UserAccountControl    int
	ObjectSID             string
}

// DomainComputer represents an Active Directory computer
type DomainComputer struct {
	SamAccountName        string
	DistinguishedName     string
	DNSHostName           string
	OperatingSystem       string
	IPAddress             string
	ServicePrincipalNames []string
}

// KerberosTicket represents a Kerberos ticket hash
type KerberosTicket struct {
	Username             string
	ServicePrincipalName string
	Hash                 string
	EncryptionType       string
	HashcatMode          int
}

// CertificateTemplate represents an ADCS certificate template
type CertificateTemplate struct {
	Name                string
	DisplayName         string
	EnrollmentFlag      int
	CertificateNameFlag int
	Permissions         []string
	Vulnerable          bool
	VulnerabilityType   string
}

// ShadowCredential represents a shadow credential entry
type ShadowCredential struct {
	Target    string
	DeviceID  string
	KeyID     string
	CertPath  string
	CreatedAt time.Time
}

// AttackResult represents the result of an attack
type AttackResult struct {
	Success   bool
	Message   string
	Data      interface{}
	Timestamp time.Time
}

// OutputFormat defines the output format for results
type OutputFormat string

const (
	OutputFormatText OutputFormat = "text"
	OutputFormatJSON OutputFormat = "json"
	OutputFormatCSV  OutputFormat = "csv"
)

// Config represents the global configuration
type Config struct {
	Domain           string
	DomainController string
	Username         string
	Password         string
	Hash             string // NT hash (hex) for pass-the-hash; alternative to Password
	DNS              string
	Verbose          bool
	OutputFormat     OutputFormat
	OutputFile       string

	// TLSMode selects the LDAP transport: "auto" (default — upgrade to LDAPS,
	// then StartTLS, then fall back to plaintext), "ldaps", "starttls", or
	// "plaintext". A confidential channel is mandatory for password and key
	// writes (unicodePwd, msDS-KeyCredentialLink); the DC refuses them otherwise.
	TLSMode string
	// TLSInsecure skips DC certificate verification. Defaults to true because AD
	// DCs almost always present self-signed / internal-CA certs.
	TLSInsecure bool
}
