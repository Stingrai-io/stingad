package mssql

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// EnumerateMSSQLServers discovers MSSQL servers via SPN enumeration
func EnumerateMSSQLServers() error {
	output.PrintHeader("MSSQL Server Enumeration")
	output.PrintInfo("Discovering MSSQL servers via SPN enumeration...")
	output.Print("")

	servers, err := getSQLServersFromSPN()
	if err != nil {
		return fmt.Errorf("SPN enumeration failed: %w", err)
	}

	if len(servers) == 0 {
		output.PrintWarning("No MSSQL servers found via SPN")
		output.PrintInfo("The domain may not have any MSSQL servers registered")
		return nil
	}

	output.PrintSuccess("Found %d MSSQL server(s)", len(servers))
	output.Print("")
	output.PrintInfo("Testing connectivity...")
	output.Print("")

	reachable := 0
	sysadminCount := 0

	for _, server := range servers {
		conn, err := Connect(server, 1433, "master")
		if err != nil {
			output.PrintError("[!] %s - Connection failed", server)
			output.PrintVerbose("    Error: %v", err)
			output.Print("")
			continue
		}

		reachable++

		// Get server information
		isSysadmin, _ := checkSysadmin(conn)
		version, _ := detectMSSQLVersion(conn)
		currentUser, _, currentDB, _ := getCurrentContext(conn)

		output.PrintSuccess("[+] %s - Connected!", server)
		if version != "" {
			output.PrintVerbose("    Version: %s", version)
		}
		output.PrintVerbose("    Current User: %s", currentUser)
		output.PrintVerbose("    Current Database: %s", currentDB)

		if isSysadmin {
			output.PrintError("    SYSADMIN: YES (full control!)")
			sysadminCount++
		} else {
			output.PrintInfo("    SYSADMIN: NO")
		}

		conn.Close()
		output.Print("")
	}

	output.Print("═══════════════════════════════════════════════════════════")
	output.PrintSuccess("Summary: %d reachable / %d total", reachable, len(servers))
	if sysadminCount > 0 {
		output.PrintError("  → %d server(s) with SYSADMIN access!", sysadminCount)
	}
	output.Print("")

	if reachable > 0 {
		output.PrintWarning("Next Steps:")
		output.PrintInfo("  • Check privileges: stingad mssql-privs --target <server>")
		output.PrintInfo("  • Execute commands: stingad mssql-exec --target <server> --command \"whoami\"")
		output.PrintInfo("  • Find impersonation: stingad mssql-impersonate --target <server>")
		output.PrintInfo("  • Enumerate links: stingad mssql-enum-links --target <server>")
	}

	return nil
}

// EnumeratePrivileges checks current user's privileges on MSSQL server
func EnumeratePrivileges(hostname string) (*PrivilegeInfo, error) {
	output.PrintHeader("MSSQL Privilege Enumeration")
	output.PrintInfo("Target: %s", hostname)
	output.Print("")

	conn, err := Connect(hostname, 1433, "master")
	if err != nil {
		return nil, fmt.Errorf("connection failed: %w", err)
	}
	defer conn.Close()

	privInfo := &PrivilegeInfo{}

	// Get current context
	currentLogin, currentUser, currentDB, err := getCurrentContext(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to get current context: %w", err)
	}

	privInfo.CurrentLogin = currentLogin
	privInfo.CurrentUser = currentUser

	output.PrintSuccess("Connected as: %s", currentLogin)
	output.PrintInfo("Current User: %s", currentUser)
	output.PrintInfo("Current Database: %s", currentDB)
	output.Print("")

	// Check sysadmin
	isSysadmin, err := checkSysadmin(conn)
	if err != nil {
		output.PrintWarning("Failed to check sysadmin role: %v", err)
	} else {
		privInfo.IsSysadmin = isSysadmin
		if isSysadmin {
			output.PrintError("SYSADMIN: YES (full control!)")
		} else {
			output.PrintInfo("SYSADMIN: NO")
		}
	}

	// Get server roles
	serverRoles, err := getServerRoles(conn)
	if err != nil {
		output.PrintVerbose("Failed to enumerate server roles: %v", err)
	} else if len(serverRoles) > 0 {
		privInfo.ServerRoles = serverRoles
		output.PrintInfo("Server Roles: %s", strings.Join(serverRoles, ", "))
	}

	// Check xp_cmdshell status
	xpEnabled, err := CheckXPCmdshellStatus(conn)
	if err != nil {
		output.PrintVerbose("Failed to check xp_cmdshell status: %v", err)
	} else {
		privInfo.XPCmdshellEnabled = xpEnabled
		if xpEnabled {
			output.PrintError("xp_cmdshell: ENABLED (can execute OS commands!)")
		} else {
			output.PrintInfo("xp_cmdshell: DISABLED")
			if isSysadmin {
				privInfo.CanEnableXPCmd = true
				output.PrintWarning("  → You can enable it (sysadmin privilege)")
			}
		}
	}

	// Get trustworthy databases
	trustworthy, err := getTrustworthyDatabases(conn)
	if err != nil {
		output.PrintVerbose("Failed to enumerate trustworthy databases: %v", err)
	} else if len(trustworthy) > 0 {
		privInfo.TrustworthyDBs = trustworthy
		output.PrintWarning("Trustworthy Databases: %s", strings.Join(trustworthy, ", "))
		output.PrintInfo("  → Can be used for privilege escalation via impersonation")
	}

	output.Print("")
	output.Print("═══════════════════════════════════════════════════════════")

	// Show attack opportunities
	if isSysadmin {
		output.PrintWarning("Attack Opportunities (SYSADMIN):")
		output.PrintInfo("  • Execute commands: stingad mssql-exec --target %s --command \"whoami\"", hostname)
		output.PrintInfo("  • Enumerate links: stingad mssql-enum-links --target %s", hostname)
		output.PrintInfo("  • Coerce authentication: stingad mssql-coerce --target %s --attacker-ip <IP>", hostname)
	} else {
		output.PrintWarning("Attack Opportunities (non-sysadmin):")
		output.PrintInfo("  • Check impersonation: stingad mssql-impersonate --target %s", hostname)
		output.PrintInfo("  • Enumerate links: stingad mssql-enum-links --target %s", hostname)
		if len(trustworthy) > 0 {
			output.PrintInfo("  • Abuse trustworthy DBs for privilege escalation")
		}
	}

	return privInfo, nil
}

// getSQLServersFromSPN queries LDAP for MSSQL SPNs
func getSQLServersFromSPN() ([]string, error) {
	ctx := auth.GetContext()
	if ctx == nil {
		return nil, fmt.Errorf("not connected to domain")
	}

	if ctx.Conn == nil {
		if err := ctx.Connect(); err != nil {
			return nil, fmt.Errorf("failed to connect to LDAP: %w", err)
		}
	}

	// Search for MSSQL SPNs
	filter := "(servicePrincipalName=MSSQLSvc/*)"
	attributes := []string{
		"sAMAccountName",
		"servicePrincipalName",
		"dNSHostName",
	}

	output.PrintVerbose("Querying LDAP for MSSQL SPNs...")

	result, err := ctx.Search(filter, attributes, ctx.BaseDN)
	if err != nil {
		return nil, fmt.Errorf("SPN query failed: %w", err)
	}

	output.PrintVerbose("Found %d account(s) with MSSQL SPNs", len(result.Entries))

	servers := make(map[string]bool)
	for _, entry := range result.Entries {
		spnValues := entry.GetAttributeValues("servicePrincipalName")
		for _, spn := range spnValues {
			if strings.HasPrefix(spn, "MSSQLSvc/") {
				hostname, _, _ := parseMSSQLSPN(spn)
				if hostname != "" {
					servers[hostname] = true
					output.PrintVerbose("  Found SPN: %s -> %s", spn, hostname)
				}
			}
		}
	}

	var serverList []string
	for server := range servers {
		serverList = append(serverList, server)
	}

	return serverList, nil
}

// CheckXPCmdshellStatus checks if xp_cmdshell is enabled
func CheckXPCmdshellStatus(conn *Connection) (bool, error) {
	query := "SELECT value FROM sys.configurations WHERE name = 'xp_cmdshell'"

	var enabled sql.NullInt64
	err := conn.QueryRow(query).Scan(&enabled)
	if err != nil {
		return false, err
	}

	if !enabled.Valid {
		return false, nil
	}

	return enabled.Int64 == 1, nil
}

// EnumerateDatabases lists all databases on target server
func EnumerateDatabases(hostname string) ([]string, error) {
	conn, err := Connect(hostname, 1433, "master")
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	query := "SELECT name FROM sys.databases WHERE state_desc = 'ONLINE'"

	rows, err := conn.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var databases []string
	for rows.Next() {
		var db string
		if err := rows.Scan(&db); err != nil {
			continue
		}
		databases = append(databases, db)
	}

	return databases, nil
}

// EnumerateLogins lists all server logins
func EnumerateLogins(conn *Connection) ([]string, error) {
	query := "SELECT name FROM sys.server_principals WHERE type_desc IN ('SQL_LOGIN', 'WINDOWS_LOGIN', 'WINDOWS_GROUP')"

	rows, err := conn.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var logins []string
	for rows.Next() {
		var login string
		if err := rows.Scan(&login); err != nil {
			continue
		}
		logins = append(logins, login)
	}

	return logins, nil
}
