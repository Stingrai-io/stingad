package bloodhound

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
	ldappkg "github.com/stingrai-io/stingad/pkg/ldap"
)

// userAccountControl bit flags we care about.
const (
	uacAccountDisabled    = 0x00000002
	uacPasswordNotReqd    = 0x00000020
	uacPasswordCantChange = 0x00000040
	uacDontReqPreAuth     = 0x00400000
	uacTrustedForDeleg    = 0x00080000
	uacTrustedToAuth      = 0x01000000
)

// methodsRun reports what data this stub actually collected. Operators (and
// BloodHound itself) read this to know what's missing.
const methodsRun = MethodGroup | MethodTrusts

// Export runs the LDAP queries needed for a BloodHound CE ingest, writes the
// individual JSON files into outDir, and bundles them into a single zip the
// BloodHound UI can drop in directly.
//
// This is a v0.1 STUB. Users, computers, groups and the domain envelope are
// populated. Aces, sessions, local admins, SPN targets, AllowedToAct,
// SIDHistory, GPO links, OU containers, and ADCS entities are intentionally
// emitted as empty arrays — see the TODOs in this file.
func Export(outDir string) (string, error) {
	ctx := auth.GetContext()
	if ctx == nil {
		return "", fmt.Errorf("authentication context not initialized")
	}
	if err := ctx.Connect(); err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}

	if outDir == "" {
		outDir = "."
	}
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", outDir, err)
	}

	domain := strings.ToUpper(ctx.Domain)
	if domain == "" {
		return "", fmt.Errorf("domain is empty; use --domain")
	}

	domainSID, functionalLevel, err := collectDomain(ctx)
	if err != nil {
		return "", fmt.Errorf("collect domain: %w", err)
	}
	output.PrintVerbose("Domain SID: %s", domainSID)

	users, err := collectUsers(ctx, domain, domainSID)
	if err != nil {
		return "", fmt.Errorf("collect users: %w", err)
	}
	output.PrintInfo("Collected %d users", len(users))

	computers, err := collectComputers(ctx, domain, domainSID)
	if err != nil {
		return "", fmt.Errorf("collect computers: %w", err)
	}
	output.PrintInfo("Collected %d computers", len(computers))

	groups, err := collectGroups(ctx, domain, domainSID)
	if err != nil {
		return "", fmt.Errorf("collect groups: %w", err)
	}
	output.PrintInfo("Collected %d groups", len(groups))

	domains := []bhDomain{makeDomain(domain, domainSID, ctx.BaseDN, functionalLevel)}

	stamp := time.Now().Format("20060102150405")
	files := []struct {
		typ     string
		entries []any
	}{
		{"users", toAny(users)},
		{"computers", toAny(computers)},
		{"groups", toAny(groups)},
		{"domains", toAny(domains)},
	}

	written := make([]string, 0, len(files))
	for _, f := range files {
		path := filepath.Join(outDir, fmt.Sprintf("%s_%s.json", stamp, f.typ))
		if err := writeEnvelope(path, f.typ, f.entries); err != nil {
			return "", err
		}
		written = append(written, path)
	}

	zipPath := filepath.Join(outDir, fmt.Sprintf("%s_bloodhound.zip", stamp))
	if err := bundleZip(zipPath, written); err != nil {
		return "", err
	}
	return zipPath, nil
}

// --- collectors --------------------------------------------------------

func collectDomain(ctx *auth.Context) (sid string, functionalLevel string, err error) {
	res, err := ctx.Search(
		"(objectClass=domain)",
		[]string{"objectSid", "msDS-Behavior-Version", "distinguishedName"},
		ctx.BaseDN,
	)
	if err != nil {
		return "", "", err
	}
	if len(res.Entries) == 0 {
		return "", "", fmt.Errorf("no domain object found")
	}
	e := res.Entries[0]
	sid = ldappkg.FormatSID(e.GetRawAttributeValue("objectSid"))
	functionalLevel = e.GetAttributeValue("msDS-Behavior-Version")
	return sid, functionalLevel, nil
}

func collectUsers(ctx *auth.Context, domain, domainSID string) ([]bhUser, error) {
	res, err := ctx.Search(
		"(&(objectClass=user)(objectCategory=person))",
		[]string{
			"sAMAccountName", "objectSid", "distinguishedName",
			"userAccountControl", "pwdLastSet", "lastLogon", "lastLogonTimestamp",
			"primaryGroupID", "servicePrincipalName", "description",
			"title", "mail", "adminCount",
		},
		"",
	)
	if err != nil {
		return nil, err
	}

	out := make([]bhUser, 0, len(res.Entries))
	for _, e := range res.Entries {
		sid := ldappkg.FormatSID(e.GetRawAttributeValue("objectSid"))
		if sid == "" || sid == "Invalid SID" {
			continue
		}
		uac := atoiSafe(e.GetAttributeValue("userAccountControl"))
		spns := e.GetAttributeValues("servicePrincipalName")
		primaryGroup := e.GetAttributeValue("primaryGroupID")

		u := bhUser{
			ObjectIdentifier: sid,
			PrimaryGroupSID:  domainSID + "-" + primaryGroup,
			Properties: userProps{
				Domain:            domain,
				Name:              strings.ToUpper(e.GetAttributeValue("sAMAccountName")) + "@" + domain,
				DomainSID:         domainSID,
				DistinguishedName: e.GetAttributeValue("distinguishedName"),
				Enabled:           uac&uacAccountDisabled == 0,
				Description:       e.GetAttributeValue("description"),
				Title:             e.GetAttributeValue("title"),
				Email:             e.GetAttributeValue("mail"),
				PwdLastSet:        adTimeToUnix(e.GetAttributeValue("pwdLastSet")),
				LastLogon:         adTimeToUnix(e.GetAttributeValue("lastLogon")),
				LastLogonTimes:    adTimeToUnix(e.GetAttributeValue("lastLogonTimestamp")),
				HasSPN:            len(spns) > 0,
				ServicePrincipal:  spns,
				UnconstrainedDel:  uac&uacTrustedForDeleg != 0,
				TrustedToAuth:     uac&uacTrustedToAuth != 0,
				PasswordNotReqd:   uac&uacPasswordNotReqd != 0,
				DontReqPreAuth:    uac&uacDontReqPreAuth != 0,
				AdminCount:        e.GetAttributeValue("adminCount") == "1",
				HighValue:         false,
			},
			HasSIDHistory:     []sidPrincip{}, // TODO v0.2: parse sIDHistory
			SPNTargets:        []any{},        // TODO v0.2: SPN-to-target mapping
			AllowedToDelegate: []sidPrincip{}, // TODO v0.2: msDS-AllowedToDelegateTo
			Aces:              []ace{},        // TODO v0.2: parse nTSecurityDescriptor
		}
		out = append(out, u)
	}
	return out, nil
}

func collectComputers(ctx *auth.Context, domain, domainSID string) ([]bhComputer, error) {
	res, err := ctx.Search(
		"(objectClass=computer)",
		[]string{
			"sAMAccountName", "objectSid", "distinguishedName", "dNSHostName",
			"operatingSystem", "userAccountControl", "primaryGroupID",
			"servicePrincipalName", "lastLogon", "lastLogonTimestamp", "pwdLastSet",
			"ms-Mcs-AdmPwdExpirationTime",
		},
		"",
	)
	if err != nil {
		return nil, err
	}

	out := make([]bhComputer, 0, len(res.Entries))
	for _, e := range res.Entries {
		sid := ldappkg.FormatSID(e.GetRawAttributeValue("objectSid"))
		if sid == "" || sid == "Invalid SID" {
			continue
		}
		uac := atoiSafe(e.GetAttributeValue("userAccountControl"))
		name := e.GetAttributeValue("dNSHostName")
		if name == "" {
			name = strings.TrimRight(e.GetAttributeValue("sAMAccountName"), "$") + "." + strings.ToLower(domain)
		}
		c := bhComputer{
			ObjectIdentifier: sid,
			PrimaryGroupSID:  domainSID + "-" + e.GetAttributeValue("primaryGroupID"),
			Properties: computerProps{
				Domain:            domain,
				Name:              strings.ToUpper(name),
				DomainSID:         domainSID,
				DistinguishedName: e.GetAttributeValue("distinguishedName"),
				Enabled:           uac&uacAccountDisabled == 0,
				UnconstrainedDel:  uac&uacTrustedForDeleg != 0,
				TrustedToAuth:     uac&uacTrustedToAuth != 0,
				OperatingSystem:   e.GetAttributeValue("operatingSystem"),
				LastLogon:         adTimeToUnix(e.GetAttributeValue("lastLogon")),
				LastLogonTimes:    adTimeToUnix(e.GetAttributeValue("lastLogonTimestamp")),
				PwdLastSet:        adTimeToUnix(e.GetAttributeValue("pwdLastSet")),
				ServicePrincipal:  e.GetAttributeValues("servicePrincipalName"),
				HasLAPS:           e.GetAttributeValue("ms-Mcs-AdmPwdExpirationTime") != "",
			},
			AllowedToDelegate:  []sidPrincip{}, // TODO v0.2
			AllowedToAct:       []sidPrincip{}, // TODO v0.2: msDS-AllowedToActOnBehalfOfOtherIdentity
			HasSIDHistory:      []sidPrincip{},
			Sessions:           emptyEdgeSet(), // TODO v0.2: NetSessionEnum
			PrivilegedSessions: emptyEdgeSet(),
			RegistrySessions:   emptyEdgeSet(),
			LocalAdmins:        emptyEdgeSet(), // TODO v0.2: SAMR query
			RemoteDesktopUsers: emptyEdgeSet(),
			DcomUsers:          emptyEdgeSet(),
			PSRemoteUsers:      emptyEdgeSet(),
			Aces:               []ace{},
		}
		out = append(out, c)
	}
	return out, nil
}

func collectGroups(ctx *auth.Context, domain, domainSID string) ([]bhGroup, error) {
	res, err := ctx.Search(
		"(objectClass=group)",
		[]string{"sAMAccountName", "objectSid", "distinguishedName", "member", "description", "adminCount"},
		"",
	)
	if err != nil {
		return nil, err
	}

	out := make([]bhGroup, 0, len(res.Entries))
	for _, e := range res.Entries {
		sid := ldappkg.FormatSID(e.GetRawAttributeValue("objectSid"))
		if sid == "" || sid == "Invalid SID" {
			continue
		}
		members := make([]sidPrincip, 0)
		for _, m := range e.GetAttributeValues("member") {
			// We only have DNs here, not SIDs — record the DN so v0.2 can
			// resolve them into SIDs without re-querying.
			members = append(members, sidPrincip{ObjectIdentifier: m, ObjectType: objBase})
		}
		g := bhGroup{
			ObjectIdentifier: sid,
			Members:          members,
			Properties: groupProps{
				Domain:            domain,
				Name:              strings.ToUpper(e.GetAttributeValue("sAMAccountName")) + "@" + domain,
				DomainSID:         domainSID,
				DistinguishedName: e.GetAttributeValue("distinguishedName"),
				AdminCount:        e.GetAttributeValue("adminCount") == "1",
				Description:       e.GetAttributeValue("description"),
			},
			Aces: []ace{},
		}
		out = append(out, g)
	}
	return out, nil
}

// --- helpers -----------------------------------------------------------

func makeDomain(domain, sid, baseDN, functional string) bhDomain {
	return bhDomain{
		ObjectIdentifier: sid,
		Properties: domainProps{
			Name:              domain,
			Domain:            domain,
			DistinguishedName: baseDN,
			HighValue:         true,
			FunctionalLevel:   functional,
		},
		Trusts:       []any{},        // TODO v0.2
		Links:        []any{},        // TODO v0.2: GPO links
		ChildObjects: []sidPrincip{}, // TODO v0.2: OU/container children
		GPOChanges:   map[string]any{"LocalAdmins": []any{}, "RemoteDesktopUsers": []any{}, "DcomUsers": []any{}, "PSRemoteUsers": []any{}, "AffectedComputers": []any{}},
		Aces:         []ace{},
	}
}

func emptyEdgeSet() edgeSet {
	return edgeSet{Collected: false, Results: []sidPrincip{}, FailureReason: "not-yet-implemented"}
}

func writeEnvelope(path, typ string, entries []any) error {
	env := envelope{
		Data: entries,
		Meta: meta{
			Type:    typ,
			Count:   len(entries),
			Version: jsonVersion,
			Methods: methodsRun,
		},
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(env)
}

func bundleZip(zipPath string, files []string) error {
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer zf.Close()

	zw := zip.NewWriter(zf)
	defer zw.Close()

	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		w, err := zw.Create(filepath.Base(p))
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// atoiSafe parses an integer string, returning 0 on any error.
func atoiSafe(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

// adTimeToUnix converts an AD-FILETIME string ("100ns since 1601-01-01") into
// Unix seconds. BloodHound expects -1 for "never logged on" and 0 for unset.
func adTimeToUnix(v string) int64 {
	if v == "" || v == "0" {
		return 0
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0
	}
	if n == 0x7FFFFFFFFFFFFFFF {
		return -1 // "never"
	}
	// 11644473600 seconds between 1601-01-01 and 1970-01-01;
	// AD stores 100-nanosecond intervals.
	return n/10000000 - 11644473600
}

// toAny converts a typed slice into []any so it can be wrapped in envelope.Data
// without per-collector special cases.
func toAny[T any](in []T) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// Silence unused-import lint when only some helpers are used (go-ldap is
// pulled in transitively by auth.Context.Search — the import is here only to
// keep the file compilable if we extend it to issue raw LDAP requests later).
var _ = ldap.NeverDerefAliases
