package ldap

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// AddUser adds a new user account to the domain
func AddUser(username, password string) error {
	output.PrintHeader("Add User Account")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Ensure connection
	if err := ctx.Connect(); err != nil {
		return fmt.Errorf("failed to connect: %w", err)
	}

	// Find base DN for Users container
	usersDN := fmt.Sprintf("CN=Users,%s", ctx.BaseDN)

	// Create the user DN
	userDN := fmt.Sprintf("CN=%s,%s", username, usersDN)

	output.PrintInfo("Creating user: %s", username)
	output.PrintVerbose("DN: %s", userDN)

	// Create add request
	addReq := ldap.NewAddRequest(userDN, nil)
	addReq.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
	addReq.Attribute("sAMAccountName", []string{username})
	addReq.Attribute("userPrincipalName", []string{username + "@" + ctx.Domain})
	addReq.Attribute("displayName", []string{username})
	// Create DISABLED (NORMAL_ACCOUNT 0x200 | ACCOUNTDISABLE 0x2 = 514). A real
	// AD DC rejects creating an *enabled* account with no policy-compliant
	// password (LDAP 53 / 0x52D ERROR_PASSWORD_RESTRICTION), so the account must
	// be born disabled, then have its password set, then be enabled.
	addReq.Attribute("userAccountControl", []string{"514"})

	// Add the user
	if err := ctx.Conn.Add(addReq); err != nil {
		return fmt.Errorf("failed to add user: %w", err)
	}

	output.PrintSuccess("User created (disabled): %s", username)

	// Set password using modify request. unicodePwd is UTF-16LE wrapped in quotes
	// and requires a confidential channel (LDAPS/StartTLS/seal) — Connect()
	// negotiates one by default.
	quotedPassword := fmt.Sprintf("\"%s\"", password)
	utf16Password := encodePasswordUTF16LE(quotedPassword)

	modReq := ldap.NewModifyRequest(userDN, nil)
	modReq.Replace("unicodePwd", []string{string(utf16Password)})

	if err := ctx.Conn.Modify(modReq); err != nil {
		// Don't enable a passwordless account; surface the real reason.
		return fmt.Errorf("user created but setting password failed (needs an encrypted LDAP channel): %w", err)
	}
	output.PrintSuccess("Password set successfully")

	// Enable the account now that it has a compliant password.
	modReq2 := ldap.NewModifyRequest(userDN, nil)
	modReq2.Replace("userAccountControl", []string{"512"}) // NORMAL_ACCOUNT (enabled)

	if err := ctx.Conn.Modify(modReq2); err != nil {
		return fmt.Errorf("password set but enabling the account failed: %w", err)
	}

	output.PrintSuccess("User account created and enabled: %s", username)
	return nil
}

// DeleteUser deletes a user account from the domain
func DeleteUser(username string, force bool) error {
	output.PrintHeader("Delete User Account")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Find the user
	filter := fmt.Sprintf("(sAMAccountName=%s)", username)
	attributes := []string{"distinguishedName", "memberOf"}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil {
		return fmt.Errorf("failed to find user: %w", err)
	}

	if len(result.Entries) == 0 {
		return fmt.Errorf("user not found: %s", username)
	}

	userDN := result.Entries[0].DN
	groups := result.Entries[0].GetAttributeValues("memberOf")

	output.PrintInfo("Found user: %s", userDN)
	if len(groups) > 0 {
		output.PrintWarning("User is member of %d group(s)", len(groups))
	}

	if !force {
		output.PrintWarning("Use --force flag to confirm deletion")
		return fmt.Errorf("deletion cancelled (use --force to confirm)")
	}

	// Delete the user
	delReq := ldap.NewDelRequest(userDN, nil)
	if err := ctx.Conn.Del(delReq); err != nil {
		return fmt.Errorf("failed to delete user: %w", err)
	}

	output.PrintSuccess("User deleted: %s", username)
	return nil
}

// AddMachine adds a new machine account to the domain
func AddMachine(machineName, password string) error {
	output.PrintHeader("Add Machine Account")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Ensure machine name ends with $
	if machineName[len(machineName)-1] != '$' {
		machineName = machineName + "$"
	}

	// Check machine account quota
	quota := getMachineAccountQuota(ctx)
	output.PrintInfo("Machine Account Quota: %d", quota)
	if quota == 0 {
		output.PrintWarning("Quota is 0 - you may not be able to add machines")
	}

	// Generate random password if not provided
	if password == "" {
		password = generateRandomPassword(32)
		output.PrintWarning("Generated random password: %s", password)
	}

	// Create machine DN
	computersDN := fmt.Sprintf("CN=Computers,%s", ctx.BaseDN)
	machineBaseName := machineName[:len(machineName)-1] // Remove $
	machineDN := fmt.Sprintf("CN=%s,%s", machineBaseName, computersDN)

	output.PrintInfo("Creating machine: %s", machineName)
	output.PrintVerbose("DN: %s", machineDN)

	// Create add request
	addReq := ldap.NewAddRequest(machineDN, nil)
	addReq.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user", "computer"})
	addReq.Attribute("sAMAccountName", []string{machineName})
	addReq.Attribute("userAccountControl", []string{"4096"}) // WORKSTATION_TRUST_ACCOUNT
	addReq.Attribute("dNSHostName", []string{fmt.Sprintf("%s.%s", machineBaseName, ctx.Domain)})
	addReq.Attribute("servicePrincipalName", []string{
		fmt.Sprintf("HOST/%s", machineBaseName),
		fmt.Sprintf("HOST/%s.%s", machineBaseName, ctx.Domain),
		fmt.Sprintf("RestrictedKrbHost/%s", machineBaseName),
		fmt.Sprintf("RestrictedKrbHost/%s.%s", machineBaseName, ctx.Domain),
	})

	// Add the machine
	if err := ctx.Conn.Add(addReq); err != nil {
		return fmt.Errorf("failed to add machine: %w", err)
	}

	output.PrintSuccess("Machine account created: %s", machineName)

	// Set password
	quotedPassword := fmt.Sprintf("\"%s\"", password)
	utf16Password := encodePasswordUTF16LE(quotedPassword)

	modReq := ldap.NewModifyRequest(machineDN, nil)
	modReq.Replace("unicodePwd", []string{string(utf16Password)})

	if err := ctx.Conn.Modify(modReq); err != nil {
		output.PrintWarning("Machine created but password set failed: %v", err)
	} else {
		output.PrintSuccess("Password set: %s", password)
	}

	return nil
}

// AddUserToGroup adds a user to a domain group
func AddUserToGroup(username, groupName string) error {
	output.PrintHeader("Add User to Group")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Find user DN
	userFilter := fmt.Sprintf("(sAMAccountName=%s)", username)
	userResult, err := ctx.Search(userFilter, []string{"distinguishedName"}, "")
	if err != nil || len(userResult.Entries) == 0 {
		return fmt.Errorf("user not found: %s", username)
	}
	userDN := userResult.Entries[0].DN

	output.PrintVerbose("User DN: %s", userDN)

	// Find group DN
	groupFilter := fmt.Sprintf("(&(objectClass=group)(|(sAMAccountName=%s)(cn=%s)))", groupName, groupName)
	groupResult, err := ctx.Search(groupFilter, []string{"distinguishedName"}, "")
	if err != nil || len(groupResult.Entries) == 0 {
		return fmt.Errorf("group not found: %s", groupName)
	}
	groupDN := groupResult.Entries[0].DN

	output.PrintVerbose("Group DN: %s", groupDN)

	// Add user to group
	modReq := ldap.NewModifyRequest(groupDN, nil)
	modReq.Add("member", []string{userDN})

	if err := ctx.Conn.Modify(modReq); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultAttributeOrValueExists) {
			return fmt.Errorf("user is already a member of this group")
		}
		return fmt.Errorf("failed to add user to group: %w", err)
	}

	output.PrintSuccess("Added %s to %s", username, groupName)
	return nil
}

// ChangePassword changes a user's password
func ChangePassword(username, newPassword string) error {
	output.PrintHeader("Change User Password")

	ctx := auth.GetContext()
	if ctx == nil {
		return fmt.Errorf("authentication context not initialized")
	}

	// Find user
	filter := fmt.Sprintf("(sAMAccountName=%s)", username)
	result, err := ctx.Search(filter, []string{"distinguishedName"}, "")
	if err != nil || len(result.Entries) == 0 {
		return fmt.Errorf("user not found: %s", username)
	}

	userDN := result.Entries[0].DN
	output.PrintInfo("Target: %s", userDN)

	// Set new password
	quotedPassword := fmt.Sprintf("\"%s\"", newPassword)
	utf16Password := encodePasswordUTF16LE(quotedPassword)

	modReq := ldap.NewModifyRequest(userDN, nil)
	modReq.Replace("unicodePwd", []string{string(utf16Password)})

	if err := ctx.Conn.Modify(modReq); err != nil {
		return fmt.Errorf("failed to change password: %w", err)
	}

	output.PrintSuccess("Password changed for: %s", username)
	return nil
}

// Helper functions

// getMachineAccountQuota retrieves the machine account quota
func getMachineAccountQuota(ctx *auth.Context) int {
	filter := "(objectClass=domain)"
	attributes := []string{"ms-DS-MachineAccountQuota"}

	result, err := ctx.Search(filter, attributes, "")
	if err != nil || len(result.Entries) == 0 {
		return 0
	}

	quotaStr := result.Entries[0].GetAttributeValue("ms-DS-MachineAccountQuota")
	if quotaStr == "" {
		return 10 // Default value
	}

	var quota int
	fmt.Sscanf(quotaStr, "%d", &quota)
	return quota
}

// encodePasswordUTF16LE encodes a password in UTF-16LE format for LDAP
func encodePasswordUTF16LE(password string) []byte {
	utf16 := make([]uint16, len(password))
	for i, r := range password {
		utf16[i] = uint16(r)
	}

	bytes := make([]byte, len(utf16)*2)
	for i, r := range utf16 {
		bytes[i*2] = byte(r)
		bytes[i*2+1] = byte(r >> 8)
	}

	return bytes
}

// generateRandomPassword generates a random password
func generateRandomPassword(length int) string {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*"
	password := make([]byte, length)

	for i := 0; i < length; i++ {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		password[i] = chars[n.Int64()]
	}

	return string(password)
}
