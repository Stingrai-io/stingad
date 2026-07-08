// Package bloodhound emits BloodHound CE (SharpHound v5) ingest files.
//
// This is a stub implementation: the JSON envelope and schema are correct,
// users/computers/groups/domains are populated from LDAP, and the heavier
// edges (Aces, Sessions, LocalAdmins, AllowedToAct, SPNTargets, SIDHistory,
// trusts, GPO links) are left as empty arrays with TODOs. Drop the JSON into
// BloodHound CE today; v0.2 fills in the missing collectors.
//
// References:
//   - SharpHound JSON schema:   https://bloodhound.specterops.io/collect-data/ce-collection/sharphound
//   - BloodHound CE ingest:     https://github.com/SpecterOps/BloodHound
package bloodhound

// jsonVersion is the SharpHound JSON schema version this exporter targets.
const jsonVersion = 5

// CollectionMethod bitflags. We don't run all of them yet; the meta.methods
// field tells BloodHound what was attempted vs. skipped.
type CollectionMethod uint32

const (
	MethodNone CollectionMethod = 0

	// Currently supported (populated from LDAP):
	MethodGroup     CollectionMethod = 1 << 1 // group memberships
	MethodContainer CollectionMethod = 1 << 2 // OU/container membership
	MethodTrusts    CollectionMethod = 1 << 3 // domain trusts
	MethodACL       CollectionMethod = 1 << 4 // DACL collection (TODO)

	// v0.2 work — left here for future bitmask construction:
	MethodSession        CollectionMethod = 1 << 5
	MethodLoggedOn       CollectionMethod = 1 << 6
	MethodObjectProps    CollectionMethod = 1 << 7
	MethodLocalGroups    CollectionMethod = 1 << 8
	MethodSPNTargets     CollectionMethod = 1 << 9
	MethodUserRights     CollectionMethod = 1 << 10
	MethodAllowedToAct   CollectionMethod = 1 << 11
	MethodAllowedToDeleg CollectionMethod = 1 << 12
	MethodCARegistry     CollectionMethod = 1 << 13
	MethodCertServices   CollectionMethod = 1 << 14
)

// envelope is the top-level structure for every SharpHound JSON file.
type envelope struct {
	Data []any `json:"data"`
	Meta meta  `json:"meta"`
}

type meta struct {
	Type    string           `json:"type"`
	Count   int              `json:"count"`
	Version int              `json:"version"`
	Methods CollectionMethod `json:"methods"`
}

// --- User entity --------------------------------------------------------

type bhUser struct {
	ObjectIdentifier  string       `json:"ObjectIdentifier"` // SID
	Properties        userProps    `json:"Properties"`
	PrimaryGroupSID   string       `json:"PrimaryGroupSID"`
	HasSIDHistory     []sidPrincip `json:"HasSIDHistory"`
	SPNTargets        []any        `json:"SPNTargets"`
	AllowedToDelegate []sidPrincip `json:"AllowedToDelegate"`
	IsACLProtected    bool         `json:"IsACLProtected"`
	Aces              []ace        `json:"Aces"`
}

type userProps struct {
	Domain            string   `json:"domain"`
	Name              string   `json:"name"` // sAMAccountName@DOMAIN
	DomainSID         string   `json:"domainsid"`
	DistinguishedName string   `json:"distinguishedname"`
	HighValue         bool     `json:"highvalue"`
	Enabled           bool     `json:"enabled"`
	Description       string   `json:"description,omitempty"`
	Title             string   `json:"title,omitempty"`
	Email             string   `json:"email,omitempty"`
	PwdLastSet        int64    `json:"pwdlastset"`
	LastLogon         int64    `json:"lastlogon"`
	LastLogonTimes    int64    `json:"lastlogontimestamp"`
	HasSPN            bool     `json:"hasspn"`
	ServicePrincipal  []string `json:"serviceprincipalnames,omitempty"`
	UnconstrainedDel  bool     `json:"unconstraineddelegation"`
	TrustedToAuth     bool     `json:"trustedtoauth"`
	PasswordNotReqd   bool     `json:"passwordnotreqd"`
	DontReqPreAuth    bool     `json:"dontreqpreauth"`
	Sensitive         bool     `json:"sensitive"`
	AdminCount        bool     `json:"admincount"`
}

// --- Computer entity ----------------------------------------------------

type bhComputer struct {
	ObjectIdentifier   string        `json:"ObjectIdentifier"`
	Properties         computerProps `json:"Properties"`
	PrimaryGroupSID    string        `json:"PrimaryGroupSID"`
	AllowedToDelegate  []sidPrincip  `json:"AllowedToDelegate"`
	AllowedToAct       []sidPrincip  `json:"AllowedToAct"`
	HasSIDHistory      []sidPrincip  `json:"HasSIDHistory"`
	Sessions           edgeSet       `json:"Sessions"`
	PrivilegedSessions edgeSet       `json:"PrivilegedSessions"`
	RegistrySessions   edgeSet       `json:"RegistrySessions"`
	LocalAdmins        edgeSet       `json:"LocalAdmins"`
	RemoteDesktopUsers edgeSet       `json:"RemoteDesktopUsers"`
	DcomUsers          edgeSet       `json:"DcomUsers"`
	PSRemoteUsers      edgeSet       `json:"PSRemoteUsers"`
	Status             *string       `json:"Status"`
	IsACLProtected     bool          `json:"IsACLProtected"`
	Aces               []ace         `json:"Aces"`
}

type computerProps struct {
	Domain            string   `json:"domain"`
	Name              string   `json:"name"` // DNS name uppercased
	DomainSID         string   `json:"domainsid"`
	DistinguishedName string   `json:"distinguishedname"`
	HighValue         bool     `json:"highvalue"`
	Enabled           bool     `json:"enabled"`
	UnconstrainedDel  bool     `json:"unconstraineddelegation"`
	TrustedToAuth     bool     `json:"trustedtoauth"`
	OperatingSystem   string   `json:"operatingsystem,omitempty"`
	LastLogon         int64    `json:"lastlogon"`
	LastLogonTimes    int64    `json:"lastlogontimestamp"`
	PwdLastSet        int64    `json:"pwdlastset"`
	ServicePrincipal  []string `json:"serviceprincipalnames,omitempty"`
	HasLAPS           bool     `json:"haslaps"`
}

// --- Group entity -------------------------------------------------------

type bhGroup struct {
	ObjectIdentifier string       `json:"ObjectIdentifier"`
	Properties       groupProps   `json:"Properties"`
	Members          []sidPrincip `json:"Members"`
	IsACLProtected   bool         `json:"IsACLProtected"`
	Aces             []ace        `json:"Aces"`
}

type groupProps struct {
	Domain            string `json:"domain"`
	Name              string `json:"name"` // GROUP@DOMAIN
	DomainSID         string `json:"domainsid"`
	DistinguishedName string `json:"distinguishedname"`
	HighValue         bool   `json:"highvalue"`
	AdminCount        bool   `json:"admincount"`
	Description       string `json:"description,omitempty"`
}

// --- Domain entity ------------------------------------------------------

type bhDomain struct {
	ObjectIdentifier string         `json:"ObjectIdentifier"`
	Properties       domainProps    `json:"Properties"`
	Trusts           []any          `json:"Trusts"`
	Links            []any          `json:"Links"`
	ChildObjects     []sidPrincip   `json:"ChildObjects"`
	GPOChanges       map[string]any `json:"GPOChanges"`
	IsACLProtected   bool           `json:"IsACLProtected"`
	Aces             []ace          `json:"Aces"`
}

type domainProps struct {
	Name              string `json:"name"`
	Domain            string `json:"domain"`
	DistinguishedName string `json:"distinguishedname"`
	HighValue         bool   `json:"highvalue"`
	FunctionalLevel   string `json:"functionallevel,omitempty"`
}

// --- Shared types -------------------------------------------------------

// sidPrincip is the {ObjectIdentifier, ObjectType} pair used everywhere
// SharpHound references another node.
type sidPrincip struct {
	ObjectIdentifier string `json:"ObjectIdentifier"`
	ObjectType       string `json:"ObjectType"`
}

// edgeSet is the wrapper around an edge collection. SharpHound emits this
// shape even when the collection is empty.
type edgeSet struct {
	Collected     bool         `json:"Collected"`
	Results       []sidPrincip `json:"Results"`
	FailureReason string       `json:"FailureReason,omitempty"`
}

// ace is the inbound-permission entry on every node. v0.2 will populate this
// from nTSecurityDescriptor DACLs.
type ace struct {
	PrincipalSID  string `json:"PrincipalSID"`
	PrincipalType string `json:"PrincipalType"`
	RightName     string `json:"RightName"`
	IsInherited   bool   `json:"IsInherited"`
}

// Object types used in sidPrincip.ObjectType. BloodHound is case-sensitive.
const (
	objUser     = "User"
	objComputer = "Computer"
	objGroup    = "Group"
	objDomain   = "Domain"
	objOU       = "OU"
	objGPO      = "GPO"
	objBase     = "Base"
)
