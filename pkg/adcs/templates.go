package adcs

import (
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	"github.com/stingrai-io/stingad/pkg/smb"
)

// CertificateTemplate represents an AD CS certificate template
type CertificateTemplate struct {
	Name                    string
	DisplayName             string
	ObjectClass             string
	EnrollmentFlag          int
	CertificateNameFlag     int
	EnrolleeSuppliesSubject bool
	ClientAuthentication    bool
	AnyPurpose              bool
	EnrollmentAgentTemplate bool
	RequiresManagerApproval bool
	AuthorizedSignatures    int
	ApplicationPolicies     []string
	ExtendedKeyUsage        []string
	Permissions             string
	VulnerableToESC1        bool
	VulnerableToESC2        bool
	VulnerableToESC3        bool
}

// CertificateAuthority represents a CA with web enrollment info
type CertificateAuthority struct {
	Name               string
	DNSHostName        string
	WebEnrollmentHTTP  bool
	WebEnrollmentHTTPS bool
	HTTPEndpoint       string
	HTTPSEndpoint      string
}

// EnumerateCertificateTemplates enumerates all certificate templates
func EnumerateCertificateTemplates() error {
	output.PrintHeader("Certificate Template Enumeration")
	output.PrintInfo("Scanning for ADCS certificate templates and ESC vulnerabilities...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return fmt.Errorf("failed to connect to LDAP: %v", err)
		}
	}

	// Build certificate templates path
	configDN := fmt.Sprintf("CN=Configuration,%s", ctx.BaseDN)
	templatesBaseDN := fmt.Sprintf("CN=Certificate Templates,CN=Public Key Services,CN=Services,%s", configDN)

	output.PrintVerbose("Searching in: %s", templatesBaseDN)

	// Search for certificate templates
	filter := "(objectClass=pKICertificateTemplate)"
	attributes := []string{
		"cn",
		"displayName",
		"msPKI-Certificate-Name-Flag",
		"msPKI-Enrollment-Flag",
		"pKIExtendedKeyUsage",
		"msPKI-Certificate-Application-Policy",
		"msPKI-RA-Signature",
		"msPKI-Template-Schema-Version",
		"nTSecurityDescriptor",
	}

	result, err := ctx.Search(filter, attributes, templatesBaseDN)
	if err != nil {
		// Check if it's because ADCS is not configured
		if strings.Contains(err.Error(), "no such object") {
			output.PrintWarning("No Certificate Templates found - ADCS may not be configured")
			return nil
		}
		return fmt.Errorf("failed to query certificate templates: %v", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No certificate templates found")
		return nil
	}

	output.PrintInfo("Found %d certificate template(s)", len(result.Entries))
	output.Print("")

	// Parse and display templates
	var templates []*CertificateTemplate
	for _, entry := range result.Entries {
		template := parseCertificateTemplate(entry)
		templates = append(templates, template)
	}

	// Display results
	displayTemplates(templates)

	return nil
}

// parseCertificateTemplate parses a certificate template LDAP entry
func parseCertificateTemplate(entry interface{}) *CertificateTemplate {
	// Type assertion to get the actual entry
	e, ok := entry.(interface {
		GetAttributeValue(string) string
		GetAttributeValues(string) []string
	})
	if !ok {
		return &CertificateTemplate{Name: "Unknown"}
	}

	template := &CertificateTemplate{
		Name:        e.GetAttributeValue("cn"),
		DisplayName: e.GetAttributeValue("displayName"),
		ObjectClass: "pKICertificateTemplate",
	}

	// Parse Certificate Name Flag
	certNameFlagStr := e.GetAttributeValue("msPKI-Certificate-Name-Flag")
	if certNameFlagStr != "" {
		template.CertificateNameFlag, _ = strconv.Atoi(certNameFlagStr)
		// CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
		template.EnrolleeSuppliesSubject = (template.CertificateNameFlag & 0x00000001) != 0
	}

	// Parse Enrollment Flag
	enrollFlagStr := e.GetAttributeValue("msPKI-Enrollment-Flag")
	if enrollFlagStr != "" {
		template.EnrollmentFlag, _ = strconv.Atoi(enrollFlagStr)
	}

	// Parse Authorized Signatures (for ESC2/ESC3)
	raSignatureStr := e.GetAttributeValue("msPKI-RA-Signature")
	if raSignatureStr != "" {
		template.AuthorizedSignatures, _ = strconv.Atoi(raSignatureStr)
	}

	// Check if manager approval required
	// CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
	template.RequiresManagerApproval = (template.EnrollmentFlag & 0x00000002) != 0

	// Parse Extended Key Usage (EKU)
	ekus := e.GetAttributeValues("pKIExtendedKeyUsage")
	appPolicies := e.GetAttributeValues("msPKI-Certificate-Application-Policy")

	template.ExtendedKeyUsage = ekus
	template.ApplicationPolicies = appPolicies

	// Combine both for checking
	allEKUs := append(ekus, appPolicies...)

	// Check for dangerous EKUs
	for _, eku := range allEKUs {
		eku = strings.ToLower(eku)
		// Client Authentication: 1.3.6.1.5.5.7.3.2
		if strings.Contains(eku, "1.3.6.1.5.5.7.3.2") || strings.Contains(eku, "client") {
			template.ClientAuthentication = true
		}
		// Any Purpose: 2.5.29.37.0
		if strings.Contains(eku, "2.5.29.37.0") {
			template.AnyPurpose = true
		}
		// Certificate Request Agent: 1.3.6.1.4.1.311.20.2.1
		if strings.Contains(eku, "1.3.6.1.4.1.311.20.2.1") {
			template.EnrollmentAgentTemplate = true
		}
	}

	// Detect ESC vulnerabilities
	detectESCVulnerabilities(template)

	return template
}

// detectESCVulnerabilities checks for common ESC vulnerabilities
func detectESCVulnerabilities(t *CertificateTemplate) {
	// ESC1: Enrollee Supplies Subject + Client Auth + No Manager Approval
	if t.EnrolleeSuppliesSubject &&
		(t.ClientAuthentication || t.AnyPurpose) &&
		!t.RequiresManagerApproval {
		t.VulnerableToESC1 = true
	}

	// ESC2: Any Purpose EKU + No Manager Approval
	if t.AnyPurpose && !t.RequiresManagerApproval {
		t.VulnerableToESC2 = true
	}

	// ESC3: Enrollment Agent Template + Low Authorized Signatures
	if t.EnrollmentAgentTemplate && t.AuthorizedSignatures < 2 {
		t.VulnerableToESC3 = true
	}
}

// displayTemplates displays certificate templates with vulnerability warnings
func displayTemplates(templates []*CertificateTemplate) {
	vulnerableCount := 0
	var vulnerableTemplates []*CertificateTemplate
	var safeTemplates []*CertificateTemplate

	// Categorize templates
	for _, template := range templates {
		if template.VulnerableToESC1 || template.VulnerableToESC2 || template.VulnerableToESC3 {
			vulnerableTemplates = append(vulnerableTemplates, template)
			vulnerableCount++
		} else {
			safeTemplates = append(safeTemplates, template)
		}
	}

	// Display vulnerable templates first
	if len(vulnerableTemplates) > 0 {
		output.PrintError("VULNERABLE CERTIFICATE TEMPLATES (%d)", len(vulnerableTemplates))
		output.PrintWarning("These templates may allow privilege escalation!")
		output.Print("")

		for _, template := range vulnerableTemplates {
			displayTemplate(template, true)
		}
	}

	// Display safe templates in verbose mode
	if len(safeTemplates) > 0 && output.IsVerboseMode() {
		output.Print("")
		output.PrintSuccess("SECURE CERTIFICATE TEMPLATES (%d)", len(safeTemplates))
		output.Print("")

		for _, template := range safeTemplates {
			displayTemplate(template, false)
		}
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total Templates:    %d", len(templates))

	if vulnerableCount > 0 {
		output.PrintError("  Vulnerable:         %d  ← POTENTIAL PRIVILEGE ESCALATION!", vulnerableCount)
	} else {
		output.PrintSuccess("  Vulnerable:         %d", vulnerableCount)
	}

	output.PrintSuccess("  Secure:             %d", len(safeTemplates))

	// Attack guidance
	if vulnerableCount > 0 {
		output.Print("")
		output.PrintWarning("EXPLOITATION:")
		output.PrintInfo("Use Certipy for ADCS attacks:")
		output.Print("  certipy find -u user@domain.local -p password -dc-ip 10.10.10.10")
		output.Print("  certipy req -u user@domain.local -p password -ca CA-NAME -template VULNERABLE-TEMPLATE")
		output.PrintInfo("Or use Certify.exe on Windows:")
		output.Print("  Certify.exe find /vulnerable")
	}
}

// displayTemplate displays a single certificate template
func displayTemplate(template *CertificateTemplate, isVulnerable bool) {
	if isVulnerable {
		output.PrintError("[!] %s", template.Name)
	} else {
		output.Print("[+] %s", template.Name)
	}

	if template.DisplayName != "" && template.DisplayName != template.Name {
		output.PrintVerbose("    Display Name: %s", template.DisplayName)
	}

	// Show dangerous properties
	if template.EnrolleeSuppliesSubject {
		output.PrintWarning("    ⚠ Enrollee Supplies Subject: YES")
	}

	if template.ClientAuthentication {
		output.PrintVerbose("    Client Authentication: YES")
	}

	if template.AnyPurpose {
		output.PrintWarning("    ⚠ Any Purpose EKU: YES")
	}

	if template.EnrollmentAgentTemplate {
		output.PrintWarning("    ⚠ Enrollment Agent Template: YES")
	}

	if template.RequiresManagerApproval {
		output.PrintVerbose("    Manager Approval Required: YES")
	}

	if template.AuthorizedSignatures > 0 {
		output.PrintVerbose("    Authorized Signatures: %d", template.AuthorizedSignatures)
	}

	// Display EKUs in verbose mode
	if output.IsVerboseMode() && len(template.ExtendedKeyUsage) > 0 {
		output.PrintVerbose("    Extended Key Usage:")
		for _, eku := range template.ExtendedKeyUsage {
			output.PrintVerbose("      - %s", eku)
		}
	}

	// Show ESC vulnerabilities
	if template.VulnerableToESC1 {
		output.PrintError("    🔥 ESC1: Subject Alternative Name abuse possible!")
		output.PrintInfo("       → Request cert for ANY user (including Domain Admin)")
	}

	if template.VulnerableToESC2 {
		output.PrintError("    🔥 ESC2: Any Purpose EKU allows authentication!")
		output.PrintInfo("       → Certificate can be used for any purpose")
	}

	if template.VulnerableToESC3 {
		output.PrintError("    🔥 ESC3: Enrollment Agent abuse possible!")
		output.PrintInfo("       → Request certificates on behalf of other users")
	}

	output.Print("")
}

// Helper function to decode hex string (for security descriptors if needed)
func decodeHex(s string) []byte {
	decoded, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return decoded
}

// CheckESC8WebEnrollment checks for ESC8 vulnerability (web enrollment endpoints)
func CheckESC8WebEnrollment() ([]*CertificateAuthority, error) {
	output.PrintHeader("ESC8 - Web Enrollment Detection")
	output.PrintInfo("Checking for ADCS web enrollment endpoints...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return nil, fmt.Errorf("not connected to domain")
	}

	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return nil, fmt.Errorf("failed to connect to LDAP: %w", err)
		}
	}

	// Build Enrollment Services path
	configDN := fmt.Sprintf("CN=Configuration,%s", ctx.BaseDN)
	enrollmentBaseDN := fmt.Sprintf("CN=Enrollment Services,CN=Public Key Services,CN=Services,%s", configDN)

	output.PrintVerbose("Searching in: %s", enrollmentBaseDN)

	// Search for Certificate Authorities
	filter := "(objectClass=pKIEnrollmentService)"
	attributes := []string{
		"cn",
		"dNSHostName",
	}

	result, err := ctx.Search(filter, attributes, enrollmentBaseDN)
	if err != nil {
		if strings.Contains(err.Error(), "no such object") {
			output.PrintWarning("No Certificate Authorities found - ADCS may not be configured")
			return nil, nil
		}
		return nil, fmt.Errorf("failed to query enrollment services: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No Certificate Authorities found")
		return nil, nil
	}

	output.PrintInfo("Found %d Certificate Authorit(y/ies)", len(result.Entries))
	output.Print("")

	var cas []*CertificateAuthority
	vulnerableCount := 0

	for _, entry := range result.Entries {
		caName := entry.GetAttributeValue("cn")
		dnsHostName := entry.GetAttributeValue("dNSHostName")

		if dnsHostName == "" {
			output.PrintVerbose("Skipping CA %s (no DNS hostname)", caName)
			continue
		}

		ca := &CertificateAuthority{
			Name:        caName,
			DNSHostName: dnsHostName,
		}

		output.PrintInfo("Checking CA: %s (%s)", caName, dnsHostName)

		// Check HTTP endpoint
		httpURL := fmt.Sprintf("http://%s/certsrv/", dnsHostName)
		if checkHTTPEndpoint(httpURL) {
			ca.WebEnrollmentHTTP = true
			ca.HTTPEndpoint = httpURL
			output.PrintError("  🔥 ESC8 - HTTP Web Enrollment ENABLED: %s", httpURL)
			output.PrintWarning("     → NTLM relay possible!")
			output.PrintInfo("     → Attack: ntlmrelayx.py -t %s --adcs", httpURL)
			vulnerableCount++
		} else {
			output.PrintVerbose("  [-] HTTP not accessible: %s", httpURL)
		}

		// Check HTTPS endpoint
		httpsURL := fmt.Sprintf("https://%s/certsrv/", dnsHostName)
		if checkHTTPEndpoint(httpsURL) {
			ca.WebEnrollmentHTTPS = true
			ca.HTTPSEndpoint = httpsURL
			output.PrintSuccess("  ✓ HTTPS Web Enrollment available: %s", httpsURL)
			output.PrintInfo("     → Can be used for certificate enrollment")
			vulnerableCount++
		} else {
			output.PrintVerbose("  [-] HTTPS not accessible: %s", httpsURL)
		}

		if ca.WebEnrollmentHTTP || ca.WebEnrollmentHTTPS {
			cas = append(cas, ca)
		}

		output.Print("")
	}

	// Summary
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total CAs:              %d", len(result.Entries))

	if vulnerableCount > 0 {
		output.PrintError("  Web Enrollment Found:   %d  ← ESC8 / NTLM Relay Risk!", vulnerableCount)
	} else {
		output.PrintSuccess("  Web Enrollment Found:   %d", vulnerableCount)
	}

	return cas, nil
}

// checkHTTPEndpoint checks if an HTTP endpoint is accessible
func checkHTTPEndpoint(url string) bool {
	client := &http.Client{
		// certsrv is an ASP app that can be slow to cold-start; 3s flapped to
		// false negatives. 10s is tolerant without hanging the scan.
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // Skip cert verification for HTTPS
			},
		},
	}

	// GET (not HEAD): certsrv reliably answers GET with a 401 NTLM challenge;
	// HEAD is frequently rejected (405/404) and caused false negatives.
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return false
	}

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	// 200, 401 (auth required), 403 (forbidden) all indicate endpoint exists
	return resp.StatusCode == 200 || resp.StatusCode == 401 || resp.StatusCode == 403
}

// CheckESC6 checks for ESC6 - EDITF_ATTRIBUTESUBJECTALTNAME2 flag on CA
func CheckESC6() error {
	output.PrintHeader("ESC6 - CA Misconfiguration Check")
	output.PrintInfo("Checking for EDITF_ATTRIBUTESUBJECTALTNAME2 flag on Certificate Authorities...")
	output.Print("")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("not connected to domain")
	}

	// Ensure LDAP connection
	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return fmt.Errorf("failed to connect to LDAP: %w", err)
		}
	}

	// Build Enrollment Services path
	configDN := fmt.Sprintf("CN=Configuration,%s", ctx.BaseDN)
	enrollmentBaseDN := fmt.Sprintf("CN=Enrollment Services,CN=Public Key Services,CN=Services,%s", configDN)

	output.PrintVerbose("Searching in: %s", enrollmentBaseDN)

	// Search for Certificate Authorities
	filter := "(objectClass=pKIEnrollmentService)"
	attributes := []string{
		"cn",
		"dNSHostName",
		"flags", // Contains EDITF_ATTRIBUTESUBJECTALTNAME2
		"certificateTemplates",
	}

	result, err := ctx.Search(filter, attributes, enrollmentBaseDN)
	if err != nil {
		if strings.Contains(err.Error(), "no such object") {
			output.PrintWarning("No Certificate Authorities found - ADCS may not be configured")
			return nil
		}
		return fmt.Errorf("failed to query enrollment services: %w", err)
	}

	if len(result.Entries) == 0 {
		output.PrintWarning("No Certificate Authorities found")
		return nil
	}

	output.PrintInfo("Found %d Certificate Authorit(y/ies)", len(result.Entries))
	output.Print("")

	vulnerableCount := 0

	for _, entry := range result.Entries {
		caName := entry.GetAttributeValue("cn")
		dnsHostName := entry.GetAttributeValue("dNSHostName")

		output.PrintInfo("Checking CA: %s", caName)
		if dnsHostName != "" {
			output.PrintVerbose("  Host: %s", dnsHostName)
		}

		// EDITF_ATTRIBUTESUBJECTALTNAME2 lives in the CA's registry EditFlags,
		// NOT in any LDAP attribute. Read it over MS-RRP (Remote Registry via
		// DCERPC/SMB) against the DC. The previous implementation tested the LDAP
		// pKIEnrollmentService "flags" attribute, which never carries this bit —
		// a guaranteed false negative on every real CA.
		editFlags, err := smb.ReadCAEditFlags(ctx.DomainController, ctx.Username, ctx.Password, ctx.Hash, ctx.Domain, caName)
		if err != nil {
			output.PrintWarning("  Could not read CA EditFlags via RPC: %v", err)
			output.PrintInfo("  → ESC6 status UNKNOWN for %s — verify manually:", caName)
			output.PrintInfo("     certutil -config \"%s\\%s\" -getreg policy\\EditFlags", dnsHostName, caName)
			output.Print("")
			continue
		}
		output.PrintVerbose("  EditFlags = 0x%06x", editFlags)

		// Check for EDITF_ATTRIBUTESUBJECTALTNAME2 (0x00040000)
		const EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
		if (editFlags & EDITF_ATTRIBUTESUBJECTALTNAME2) != 0 {
			output.PrintError("  🔥 ESC6 VULNERABLE: EDITF_ATTRIBUTESUBJECTALTNAME2 is ENABLED!")
			output.PrintWarning("     → ANY template can be used to specify Subject Alternative Name")
			output.PrintWarning("     → Even templates that don't have ENROLLEE_SUPPLIES_SUBJECT flag")
			output.PrintInfo("     → Allows certificate-based impersonation attacks")
			output.Print("")
			output.PrintWarning("  Exploitation:")
			output.PrintInfo("    1. Request certificate from ANY template")
			output.PrintInfo("    2. Specify SAN for target user (e.g., administrator@domain.com)")
			output.PrintInfo("    3. Use certificate for authentication")
			output.Print("")
			vulnerableCount++
		} else {
			output.PrintSuccess("  ✓ Not vulnerable to ESC6")
		}

		output.Print("")
	}

	// Summary
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintInfo("Summary:")
	output.Print("  Total CAs:              %d", len(result.Entries))

	if vulnerableCount > 0 {
		output.PrintError("  Vulnerable to ESC6:     %d  ← CRITICAL!", vulnerableCount)
		output.Print("")
		output.PrintError("REMEDIATION:")
		output.PrintInfo("  1. On the CA server, run:")
		output.PrintInfo("     certutil -config \"CA_NAME\" -setreg policy\\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2")
		output.PrintInfo("  2. Restart Certificate Services:")
		output.PrintInfo("     net stop certsvc && net start certsvc")
		output.PrintInfo("  3. Verify the flag is removed:")
		output.PrintInfo("     certutil -getreg policy\\EditFlags")
	} else {
		output.PrintSuccess("  Vulnerable to ESC6:     %d", vulnerableCount)
		output.PrintInfo("")
		output.PrintSuccess("No ESC6 vulnerabilities found - CAs are properly configured")
	}

	return nil
}
