package ldap

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// AccessMask constants for common permissions
const (
	// Generic rights
	GenericAll     uint32 = 0x10000000
	GenericExecute uint32 = 0x20000000
	GenericWrite   uint32 = 0x40000000
	GenericRead    uint32 = 0x80000000

	// Standard rights
	Delete               uint32 = 0x00010000
	ReadControl          uint32 = 0x00020000
	WriteDACL            uint32 = 0x00040000
	WriteOwner           uint32 = 0x00080000
	Synchronize          uint32 = 0x00100000
	AccessSystemSecurity uint32 = 0x01000000
	MaximumAllowed       uint32 = 0x02000000

	// Active Directory specific rights
	ADCreateChild   uint32 = 0x00000001
	ADDeleteChild   uint32 = 0x00000002
	ADListChildren  uint32 = 0x00000004
	ADSelf          uint32 = 0x00000008
	ADReadProperty  uint32 = 0x00000010
	ADWriteProperty uint32 = 0x00000020
	ADDeleteTree    uint32 = 0x00000040
	ADListObject    uint32 = 0x00000080
	ADControlAccess uint32 = 0x00000100

	// Combined masks
	FullControl uint32 = 0x000F01FF
)

// Well-known SIDs
var WellKnownSIDs = map[string]string{
	"S-1-0-0":      "NULL SID",
	"S-1-1-0":      "Everyone",
	"S-1-2-0":      "LOCAL",
	"S-1-3-0":      "CREATOR OWNER",
	"S-1-3-1":      "CREATOR GROUP",
	"S-1-5-1":      "Dialup",
	"S-1-5-2":      "Network",
	"S-1-5-3":      "Batch",
	"S-1-5-4":      "Interactive",
	"S-1-5-6":      "Service",
	"S-1-5-7":      "Anonymous Logon",
	"S-1-5-9":      "Enterprise Domain Controllers",
	"S-1-5-10":     "Principal Self",
	"S-1-5-11":     "Authenticated Users",
	"S-1-5-18":     "Local System",
	"S-1-5-19":     "Local Service",
	"S-1-5-20":     "Network Service",
	"S-1-5-32-544": "BUILTIN\\Administrators",
	"S-1-5-32-545": "BUILTIN\\Users",
	"S-1-5-32-546": "BUILTIN\\Guests",
	"S-1-5-32-547": "BUILTIN\\Power Users",
	"S-1-5-32-548": "BUILTIN\\Account Operators",
	"S-1-5-32-549": "BUILTIN\\Server Operators",
	"S-1-5-32-550": "BUILTIN\\Print Operators",
	"S-1-5-32-551": "BUILTIN\\Backup Operators",
	"S-1-5-32-552": "BUILTIN\\Replicators",
}

// Domain RID constants
const (
	DomainAdminsRID              = 512
	DomainUsersRID               = 513
	DomainGuestsRID              = 514
	DomainComputersRID           = 515
	DomainControllersRID         = 516
	SchemaAdminsRID              = 518
	EnterpriseAdminsRID          = 519
	GroupPolicyCreatorOwnersRID  = 520
	ReadOnlyDomainControllersRID = 521
)

// ACE represents an Access Control Entry
type ACE struct {
	Type        uint8
	Flags       uint8
	Size        uint16
	AccessMask  uint32
	SID         string
	ObjectType  string
	Permissions []string
}

// SecurityDescriptor represents a parsed security descriptor
type SecurityDescriptor struct {
	Revision uint8
	Control  uint16
	Owner    string
	Group    string
	DACL     []ACE
	SACL     []ACE
}

// VulnerableObject represents an object with exploitable ACLs
type VulnerableObject struct {
	ObjectDN       string
	ObjectType     string
	ObjectName     string
	VulnerableACEs []VulnerableACE
}

// VulnerableACE represents a dangerous permission
type VulnerableACE struct {
	Trustee         string
	TrusteeSID      string
	DangerousRights []string
	AccessMask      uint32
}

// ParseSecurityDescriptor parses a binary security descriptor
func ParseSecurityDescriptor(data []byte) (*SecurityDescriptor, error) {
	if len(data) < 20 {
		return nil, fmt.Errorf("security descriptor too short")
	}

	sd := &SecurityDescriptor{}

	// Parse header
	sd.Revision = data[0]
	// data[1] is Sbz1 (reserved)
	sd.Control = binary.LittleEndian.Uint16(data[2:4])

	// Parse offsets
	ownerOffset := binary.LittleEndian.Uint32(data[4:8])
	groupOffset := binary.LittleEndian.Uint32(data[8:12])
	saclOffset := binary.LittleEndian.Uint32(data[12:16])
	daclOffset := binary.LittleEndian.Uint32(data[16:20])

	// Parse Owner SID
	if ownerOffset > 0 && int(ownerOffset) < len(data) {
		sid, err := parseSID(data[ownerOffset:])
		if err == nil {
			sd.Owner = sid
		}
	}

	// Parse Group SID
	if groupOffset > 0 && int(groupOffset) < len(data) {
		sid, err := parseSID(data[groupOffset:])
		if err == nil {
			sd.Group = sid
		}
	}

	// Parse DACL
	if daclOffset > 0 && int(daclOffset) < len(data) {
		dacl, err := parseACL(data[daclOffset:])
		if err == nil {
			sd.DACL = dacl
		}
	}

	// Parse SACL
	if saclOffset > 0 && int(saclOffset) < len(data) {
		sacl, err := parseACL(data[saclOffset:])
		if err == nil {
			sd.SACL = sacl
		}
	}

	return sd, nil
}

// parseACL parses an Access Control List
func parseACL(data []byte) ([]ACE, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("ACL too short")
	}

	// ACL Header: Revision(1) + Sbz1(1) + Size(2) + AceCount(2) + Sbz2(2)
	aceCount := binary.LittleEndian.Uint16(data[4:6])

	var aces []ACE
	offset := 8 // Start after ACL header

	for i := 0; i < int(aceCount); i++ {
		if offset+4 > len(data) {
			break
		}

		ace := ACE{}
		ace.Type = data[offset]
		ace.Flags = data[offset+1]
		ace.Size = binary.LittleEndian.Uint16(data[offset+2 : offset+4])

		if offset+int(ace.Size) > len(data) {
			break
		}

		aceData := data[offset : offset+int(ace.Size)]

		// Parse AccessMask (4 bytes after header)
		if len(aceData) >= 8 {
			ace.AccessMask = binary.LittleEndian.Uint32(aceData[4:8])

			// Parse SID (starts at offset 8 for standard ACE)
			sidOffset := 8
			if ace.Type == 0x05 || ace.Type == 0x06 { // Object ACE types
				// Object ACEs have additional fields
				sidOffset = 8 + 16 + 16 // Flags + ObjectType + InheritedObjectType
				if len(aceData) > sidOffset {
					ace.ObjectType = hex.EncodeToString(aceData[12:28])
				}
			}

			if len(aceData) > sidOffset {
				sid, err := parseSID(aceData[sidOffset:])
				if err == nil {
					ace.SID = sid
				}
			}

			// Map access mask to permission names
			ace.Permissions = mapAccessMaskToPermissions(ace.AccessMask)
		}

		aces = append(aces, ace)
		offset += int(ace.Size)
	}

	return aces, nil
}

// parseSID parses a binary SID to string format
func parseSID(data []byte) (string, error) {
	if len(data) < 8 {
		return "", fmt.Errorf("SID too short")
	}

	revision := data[0]
	subAuthCount := int(data[1])

	if len(data) < 8+subAuthCount*4 {
		return "", fmt.Errorf("SID data incomplete")
	}

	// Parse authority (6 bytes, big-endian)
	authority := uint64(data[2])<<40 | uint64(data[3])<<32 |
		uint64(data[4])<<24 | uint64(data[5])<<16 |
		uint64(data[6])<<8 | uint64(data[7])

	sid := fmt.Sprintf("S-%d-%d", revision, authority)

	// Parse sub-authorities (little-endian)
	for i := 0; i < subAuthCount; i++ {
		offset := 8 + i*4
		subAuth := binary.LittleEndian.Uint32(data[offset : offset+4])
		sid += fmt.Sprintf("-%d", subAuth)
	}

	return sid, nil
}

// mapAccessMaskToPermissions converts an access mask to permission names
func mapAccessMaskToPermissions(mask uint32) []string {
	var perms []string

	if mask&GenericAll != 0 {
		perms = append(perms, "GenericAll")
	}
	if mask&GenericWrite != 0 {
		perms = append(perms, "GenericWrite")
	}
	if mask&GenericRead != 0 {
		perms = append(perms, "GenericRead")
	}
	if mask&GenericExecute != 0 {
		perms = append(perms, "GenericExecute")
	}
	if mask&WriteDACL != 0 {
		perms = append(perms, "WriteDacl")
	}
	if mask&WriteOwner != 0 {
		perms = append(perms, "WriteOwner")
	}
	if mask&FullControl != 0 {
		perms = append(perms, "FullControl")
	}
	if mask&ADWriteProperty != 0 {
		perms = append(perms, "WriteProperty")
	}
	if mask&ADSelf != 0 {
		perms = append(perms, "Self")
	}

	if len(perms) == 0 {
		perms = append(perms, fmt.Sprintf("0x%08X", mask))
	}

	return perms
}

// isDangerousPermission checks if a permission is exploitable
func isDangerousPermission(mask uint32) bool {
	dangerous := []uint32{
		GenericAll,
		GenericWrite,
		WriteDACL,
		WriteOwner,
		FullControl,
	}

	for _, d := range dangerous {
		if mask&d != 0 {
			return true
		}
	}

	// Check for WriteProperty (can be used to modify attributes)
	if mask&ADWriteProperty != 0 {
		return true
	}

	return false
}

// ResolveSID resolves a SID to a username/group name
func ResolveSID(sid string, ctx *auth.Context) string {
	// Check well-known SIDs first
	if name, ok := WellKnownSIDs[sid]; ok {
		return name
	}

	// Check if it's a domain SID with RID
	parts := strings.Split(sid, "-")
	if len(parts) >= 8 {
		// Extract RID (last component)
		rid := parts[len(parts)-1]

		// Check well-known domain RIDs
		switch rid {
		case "512":
			return "Domain Admins"
		case "513":
			return "Domain Users"
		case "514":
			return "Domain Guests"
		case "515":
			return "Domain Computers"
		case "516":
			return "Domain Controllers"
		case "518":
			return "Schema Admins"
		case "519":
			return "Enterprise Admins"
		case "520":
			return "Group Policy Creator Owners"
		case "521":
			return "Read-Only Domain Controllers"
		}
	}

	// Try to resolve via LDAP
	if ctx != nil && ctx.Conn != nil {
		filter := fmt.Sprintf("(objectSid=%s)", sid)
		attrs := []string{"sAMAccountName", "cn"}

		result, err := ctx.Search(filter, attrs, ctx.BaseDN)
		if err == nil && len(result.Entries) > 0 {
			name := result.Entries[0].GetAttributeValue("sAMAccountName")
			if name == "" {
				name = result.Entries[0].GetAttributeValue("cn")
			}
			if name != "" {
				return name
			}
		}
	}

	// Return SID if we can't resolve it
	return sid
}

// FindVulnerableACLs finds objects with exploitable permissions
func FindVulnerableACLs() error {
	output.PrintHeader("DACL/ACL Analysis - Privilege Escalation Finder")
	output.PrintInfo("Searching for objects with exploitable permissions...")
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

	// Search for interesting objects (users, groups, computers, OUs, GPOs)
	targets := []struct {
		Filter      string
		ObjectType  string
		Description string
	}{
		{"(objectClass=user)", "User", "Users"},
		{"(objectClass=group)", "Group", "Groups"},
		{"(objectClass=computer)", "Computer", "Computers"},
		{"(objectClass=organizationalUnit)", "OU", "Organizational Units"},
		{"(objectClass=groupPolicyContainer)", "GPO", "Group Policy Objects"},
		{"(objectClass=domain)", "Domain", "Domain Object"},
	}

	var allVulnerable []*VulnerableObject

	for _, target := range targets {
		output.PrintInfo("Checking %s...", target.Description)

		// Search for objects
		attrs := []string{"distinguishedName", "sAMAccountName", "cn", "nTSecurityDescriptor"}

		baseDN := ctx.BaseDN
		if target.ObjectType == "GPO" {
			baseDN = fmt.Sprintf("CN=Policies,CN=System,%s", ctx.BaseDN)
		}

		result, err := ctx.Search(target.Filter, attrs, baseDN)
		if err != nil {
			output.PrintVerbose("  Failed to query %s: %v", target.Description, err)
			continue
		}

		// Analyze each object's ACL
		for _, entry := range result.Entries {
			dn := entry.GetAttributeValue("distinguishedName")
			name := entry.GetAttributeValue("sAMAccountName")
			if name == "" {
				name = entry.GetAttributeValue("cn")
			}

			// Get security descriptor
			sdBytes := entry.GetRawAttributeValue("nTSecurityDescriptor")
			if len(sdBytes) == 0 {
				continue
			}

			// Parse security descriptor
			sd, err := ParseSecurityDescriptor(sdBytes)
			if err != nil {
				output.PrintVerbose("  Failed to parse SD for %s: %v", name, err)
				continue
			}

			// Check for vulnerable ACEs
			var vulnACEs []VulnerableACE
			for _, ace := range sd.DACL {
				if isDangerousPermission(ace.AccessMask) {
					// Resolve SID to name
					trustee := ResolveSID(ace.SID, ctx)

					// Skip if it's a privileged group (expected to have high permissions)
					if isPrivilegedPrincipal(trustee) {
						continue
					}

					vulnACEs = append(vulnACEs, VulnerableACE{
						Trustee:         trustee,
						TrusteeSID:      ace.SID,
						DangerousRights: ace.Permissions,
						AccessMask:      ace.AccessMask,
					})
				}
			}

			if len(vulnACEs) > 0 {
				allVulnerable = append(allVulnerable, &VulnerableObject{
					ObjectDN:       dn,
					ObjectType:     target.ObjectType,
					ObjectName:     name,
					VulnerableACEs: vulnACEs,
				})
			}
		}
	}

	// Display results
	if len(allVulnerable) == 0 {
		output.PrintSuccess("No exploitable ACL misconfigurations found!")
		output.PrintInfo("All objects have properly configured permissions")
		return nil
	}

	output.PrintError("Found %d object(s) with exploitable permissions!", len(allVulnerable))
	output.Print("")

	displayVulnerableObjects(allVulnerable)

	return nil
}

// displayVulnerableObjects displays vulnerable objects
func displayVulnerableObjects(objects []*VulnerableObject) {
	for i, obj := range objects {
		if i > 0 {
			output.Print("")
		}

		output.PrintError("[!] %s: %s", obj.ObjectType, obj.ObjectName)
		output.PrintVerbose("    DN: %s", obj.ObjectDN)

		for _, ace := range obj.VulnerableACEs {
			output.PrintWarning("    🔥 %s has:", ace.Trustee)
			for _, right := range ace.DangerousRights {
				output.PrintInfo("       - %s", right)
			}
		}

		output.PrintInfo("    → Privilege Escalation: %s can modify this %s",
			obj.VulnerableACEs[0].Trustee, strings.ToLower(obj.ObjectType))
	}

	// Summary
	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintError("PRIVILEGE ESCALATION OPPORTUNITIES")
	output.Print("")
	output.PrintWarning("Impact:")
	output.PrintInfo("  • Modify object attributes (passwords, group membership)")
	output.PrintInfo("  • Add users to privileged groups")
	output.PrintInfo("  • Modify GPO settings for code execution")
	output.PrintInfo("  • Change object ownership")
	output.Print("")
	output.PrintWarning("Exploitation:")
	output.PrintInfo("  • Use PowerView/PowerSploit to modify objects")
	output.PrintInfo("  • Add-DomainGroupMember / Set-DomainObject")
	output.PrintInfo("  • Modify GPO for privilege escalation")
}

// isPrivilegedPrincipal checks if a principal is expected to have high permissions
func isPrivilegedPrincipal(name string) bool {
	privileged := []string{
		"Domain Admins",
		"Enterprise Admins",
		"Administrators",
		"BUILTIN\\Administrators",
		"SYSTEM",
		"Local System",
		"Schema Admins",
		"CREATOR OWNER",
	}

	nameLower := strings.ToLower(name)
	for _, priv := range privileged {
		if strings.Contains(nameLower, strings.ToLower(priv)) {
			return true
		}
	}

	return false
}

// UserContext represents the current user's security context
type UserContext struct {
	Username  string
	SID       string
	Groups    []GroupMembership
	GroupSIDs []string
}

// GroupMembership represents a group the user belongs to
type GroupMembership struct {
	Name string
	DN   string
	SID  string
}

// ControlledObject represents an object the user can modify
type ControlledObject struct {
	ObjectDN    string
	ObjectType  string
	ObjectName  string
	GrantedBy   string // Username or group name
	Permissions []string
	AccessMask  uint32
}

// GetCurrentUserContext retrieves the current user's SID and group memberships
func GetCurrentUserContext(ctx *auth.Context) (*UserContext, error) {
	if ctx == nil || ctx.Conn == nil {
		return nil, fmt.Errorf("not connected to domain")
	}

	userCtx := &UserContext{
		Username: ctx.Username,
	}

	// Search for current user
	filter := fmt.Sprintf("(sAMAccountName=%s)", ctx.Username)
	attrs := []string{"objectSid", "memberOf", "distinguishedName"}

	result, err := ctx.Search(filter, attrs, ctx.BaseDN)
	if err != nil {
		return nil, fmt.Errorf("failed to find current user: %w", err)
	}

	if len(result.Entries) == 0 {
		return nil, fmt.Errorf("current user not found in directory")
	}

	entry := result.Entries[0]

	// Get user SID
	sidBytes := entry.GetRawAttributeValue("objectSid")
	if len(sidBytes) > 0 {
		sid, err := parseSID(sidBytes)
		if err == nil {
			userCtx.SID = sid
			userCtx.GroupSIDs = append(userCtx.GroupSIDs, sid)
		}
	}

	// Get direct group memberships
	memberOf := entry.GetAttributeValues("memberOf")
	for _, groupDN := range memberOf {
		// Query group to get its SID
		groupFilter := fmt.Sprintf("(distinguishedName=%s)", groupDN)
		groupAttrs := []string{"sAMAccountName", "objectSid", "cn"}

		groupResult, err := ctx.Search(groupFilter, groupAttrs, ctx.BaseDN)
		if err != nil || len(groupResult.Entries) == 0 {
			continue
		}

		groupEntry := groupResult.Entries[0]
		groupName := groupEntry.GetAttributeValue("sAMAccountName")
		if groupName == "" {
			groupName = groupEntry.GetAttributeValue("cn")
		}

		groupSIDBytes := groupEntry.GetRawAttributeValue("objectSid")
		var groupSID string
		if len(groupSIDBytes) > 0 {
			groupSID, _ = parseSID(groupSIDBytes)
			userCtx.GroupSIDs = append(userCtx.GroupSIDs, groupSID)
		}

		userCtx.Groups = append(userCtx.Groups, GroupMembership{
			Name: groupName,
			DN:   groupDN,
			SID:  groupSID,
		})
	}

	// Add well-known groups that authenticated users are always part of
	userCtx.GroupSIDs = append(userCtx.GroupSIDs, "S-1-5-11") // Authenticated Users
	userCtx.GroupSIDs = append(userCtx.GroupSIDs, "S-1-1-0")  // Everyone

	return userCtx, nil
}

// FindMyRights finds objects the current user can modify
func FindMyRights() error {
	output.PrintHeader("My Rights - What Can I Modify?")
	output.PrintInfo("Analyzing permissions for current user...")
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

	// Get current user context
	output.PrintInfo("Current User: %s", ctx.Username)
	userCtx, err := GetCurrentUserContext(ctx)
	if err != nil {
		return fmt.Errorf("failed to get user context: %w", err)
	}

	output.PrintInfo("User SID: %s", userCtx.SID)
	output.PrintInfo("Member of %d group(s)", len(userCtx.Groups))

	if output.IsVerboseMode() && len(userCtx.Groups) > 0 {
		output.PrintVerbose("Groups:")
		for _, group := range userCtx.Groups {
			output.PrintVerbose("  - %s", group.Name)
		}
	}
	output.Print("")

	// Search for interesting objects
	targets := []struct {
		Filter      string
		ObjectType  string
		Description string
	}{
		{"(objectClass=user)", "User", "Users"},
		{"(objectClass=group)", "Group", "Groups"},
		{"(objectClass=computer)", "Computer", "Computers"},
		{"(objectClass=organizationalUnit)", "OU", "Organizational Units"},
		{"(objectClass=groupPolicyContainer)", "GPO", "Group Policy Objects"},
		{"(objectClass=domain)", "Domain", "Domain Object"},
	}

	var controlled []*ControlledObject

	for _, target := range targets {
		output.PrintInfo("Checking %s...", target.Description)

		attrs := []string{"distinguishedName", "sAMAccountName", "cn", "nTSecurityDescriptor"}

		baseDN := ctx.BaseDN
		if target.ObjectType == "GPO" {
			baseDN = fmt.Sprintf("CN=Policies,CN=System,%s", ctx.BaseDN)
		}

		result, err := ctx.Search(target.Filter, attrs, baseDN)
		if err != nil {
			output.PrintVerbose("  Failed to query %s: %v", target.Description, err)
			continue
		}

		// Analyze each object
		for _, entry := range result.Entries {
			dn := entry.GetAttributeValue("distinguishedName")
			name := entry.GetAttributeValue("sAMAccountName")
			if name == "" {
				name = entry.GetAttributeValue("cn")
			}

			// Skip self
			if strings.EqualFold(name, ctx.Username) {
				continue
			}

			// Get security descriptor
			sdBytes := entry.GetRawAttributeValue("nTSecurityDescriptor")
			if len(sdBytes) == 0 {
				continue
			}

			// Parse security descriptor
			sd, err := ParseSecurityDescriptor(sdBytes)
			if err != nil {
				continue
			}

			// Check if current user has dangerous permissions
			for _, ace := range sd.DACL {
				if !isDangerousPermission(ace.AccessMask) {
					continue
				}

				// Check if ACE applies to current user or their groups
				grantedBy := ""
				for _, userSID := range userCtx.GroupSIDs {
					if ace.SID == userSID {
						// Find the name for this SID
						if ace.SID == userCtx.SID {
							grantedBy = ctx.Username
						} else {
							// Find group name
							for _, group := range userCtx.Groups {
								if group.SID == ace.SID {
									grantedBy = group.Name
									break
								}
							}
							if grantedBy == "" {
								grantedBy = ResolveSID(ace.SID, ctx)
							}
						}
						break
					}
				}

				if grantedBy != "" {
					controlled = append(controlled, &ControlledObject{
						ObjectDN:    dn,
						ObjectType:  target.ObjectType,
						ObjectName:  name,
						GrantedBy:   grantedBy,
						Permissions: ace.Permissions,
						AccessMask:  ace.AccessMask,
					})
					break // Only report once per object
				}
			}
		}
	}

	// Display results
	if len(controlled) == 0 {
		output.PrintWarning("You don't have sensitive permissions on any enumerated objects")
		output.PrintInfo("This doesn't mean you can't escalate - try other techniques:")
		output.PrintInfo("  • Kerberoasting (service accounts with weak passwords)")
		output.PrintInfo("  • AS-REP Roasting (accounts without pre-auth)")
		output.PrintInfo("  • Password spraying (weak domain passwords)")
		output.PrintInfo("  • LAPS password reading (if delegated)")
		return nil
	}

	output.PrintSuccess("Found %d object(s) you can modify!", len(controlled))
	output.Print("")

	displayControlledObjects(controlled, ctx.Username)

	return nil
}

// displayControlledObjects displays objects the user can modify
func displayControlledObjects(objects []*ControlledObject, currentUser string) {
	// Group by type
	byType := make(map[string][]*ControlledObject)
	for _, obj := range objects {
		byType[obj.ObjectType] = append(byType[obj.ObjectType], obj)
	}

	// Display by type
	for objType, objs := range byType {
		output.PrintWarning("═══ %ss (%d) ═══", objType, len(objs))
		output.Print("")

		for _, obj := range objs {
			output.PrintSuccess("[✓] %s", obj.ObjectName)
			output.PrintVerbose("    DN: %s", obj.ObjectDN)
			output.PrintInfo("    Granted by: %s", obj.GrantedBy)
			output.PrintInfo("    Permissions:")
			for _, perm := range obj.Permissions {
				output.PrintInfo("      - %s", perm)
			}

			// Show exploitation advice
			switch objType {
			case "User":
				output.PrintWarning("    🔥 You can reset this user's password!")
				output.PrintInfo("       → net rpc password %s -U %s", obj.ObjectName, currentUser)
			case "Group":
				output.PrintWarning("    🔥 You can add yourself to this group!")
				output.PrintInfo("       → net rpc group addmem \"%s\" %s -U %s", obj.ObjectName, currentUser, currentUser)
			case "GPO":
				output.PrintWarning("    🔥 You can modify this GPO for code execution!")
				output.PrintInfo("       → Edit GPO via RSAT or SharpGPOAbuse")
			case "Computer":
				output.PrintWarning("    🔥 You can perform RBCD or Shadow Credentials attack!")
				output.PrintInfo("       → stingad rbcd-set --target %s --controlled <your_machine>", obj.ObjectName)
			case "OU":
				output.PrintWarning("    🔥 You can modify objects in this OU!")
				output.PrintInfo("       → Create GPO linked to this OU")
			}

			output.Print("")
		}
	}

	// Summary
	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintSuccess("PRIVILEGE ESCALATION OPPORTUNITIES FOR YOU")
	output.Print("")
	output.PrintWarning("Next Steps:")

	hasUsers := len(byType["User"]) > 0
	hasGroups := len(byType["Group"]) > 0
	hasGPOs := len(byType["GPO"]) > 0
	hasComputers := len(byType["Computer"]) > 0

	if hasUsers {
		output.PrintInfo("  1. Reset user password → Kerberoast or use their permissions")
	}
	if hasGroups {
		output.PrintInfo("  2. Add yourself to privileged groups → Instant escalation")
	}
	if hasGPOs {
		output.PrintInfo("  3. Modify GPO → Code execution on all linked computers")
	}
	if hasComputers {
		output.PrintInfo("  4. RBCD/Shadow Credentials → Impersonate users on that computer")
	}

	output.Print("")
	output.PrintInfo("Use -v flag for more details and DNs")
}
