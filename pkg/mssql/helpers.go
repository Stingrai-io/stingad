package mssql

import (
	"database/sql"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/stingrai-io/stingad/internal/output"
)

// formatServerName normalizes server names
func formatServerName(hostname string) string {
	// Remove domain suffix if present
	if idx := strings.Index(hostname, "."); idx != -1 {
		return hostname[:idx]
	}
	return hostname
}

// parseSQLError parses SQL error messages for common issues
func parseSQLError(err error) (isPermissionError bool, isXPCmdshellDisabled bool, message string) {
	if err == nil {
		return false, false, ""
	}

	errStr := err.Error()

	// Permission errors
	if strings.Contains(errStr, "permission denied") ||
		strings.Contains(errStr, "blocked by") ||
		strings.Contains(errStr, "LOGIN cannot be used with EXECUTE AS") ||
		strings.Contains(errStr, "not have permission") ||
		strings.Contains(errStr, "IMPERSONATE") {
		return true, false, errStr
	}

	// xp_cmdshell disabled
	if strings.Contains(errStr, "xp_cmdshell") ||
		strings.Contains(errStr, "component 'xp_cmdshell' is turned off") ||
		strings.Contains(errStr, "blocked because the component") {
		return false, true, errStr
	}

	// Generic error
	return false, false, errStr
}

// detectMSSQLVersion queries the SQL Server version
func detectMSSQLVersion(conn *Connection) (string, error) {
	version, err := conn.QuerySingle("SELECT @@VERSION")
	if err != nil {
		return "", err
	}

	// Parse version to get just the first line (e.g., "Microsoft SQL Server 2019...")
	lines := strings.Split(version, "\n")
	if len(lines) > 0 {
		return strings.TrimSpace(lines[0]), nil
	}

	return version, nil
}

// getCurrentContext gets current login, user, and database
func getCurrentContext(conn *Connection) (login, user, database string, err error) {
	query := "SELECT SYSTEM_USER, USER_NAME(), DB_NAME()"

	row := conn.QueryRow(query)
	err = row.Scan(&login, &user, &database)
	if err != nil {
		return "", "", "", err
	}

	return login, user, database, nil
}

// sanitizeCommand escapes single quotes in SQL commands
func sanitizeCommand(command string) string {
	// Escape single quotes by doubling them
	return strings.ReplaceAll(command, "'", "''")
}

// parseMSSQLSPN parses a MSSQL SPN into hostname, instance, and port
func parseMSSQLSPN(spn string) (hostname string, instance string, port int) {
	// SPN format: MSSQLSvc/hostname.domain:port or MSSQLSvc/hostname.domain:instance

	if !strings.HasPrefix(spn, "MSSQLSvc/") {
		return "", "", 0
	}

	// Remove MSSQLSvc/ prefix
	parts := strings.TrimPrefix(spn, "MSSQLSvc/")

	// Split on colon to separate host from port/instance
	if strings.Contains(parts, ":") {
		hostPort := strings.SplitN(parts, ":", 2)
		hostname = hostPort[0]

		// Check if it's a port number or instance name
		if portNum, err := strconv.Atoi(hostPort[1]); err == nil {
			port = portNum
		} else {
			instance = hostPort[1]
		}
	} else {
		hostname = parts
		port = 1433 // Default port
	}

	// Remove domain suffix from hostname
	if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}

	return hostname, instance, port
}

// checkSysadmin checks if current user has sysadmin role
func checkSysadmin(conn *Connection) (bool, error) {
	query := "SELECT IS_SRVROLEMEMBER('sysadmin')"

	var isSysadmin sql.NullInt64
	err := conn.QueryRow(query).Scan(&isSysadmin)
	if err != nil {
		return false, err
	}

	if !isSysadmin.Valid {
		return false, nil
	}

	return isSysadmin.Int64 == 1, nil
}

// getServerRoles gets all server roles for current user
func getServerRoles(conn *Connection) ([]string, error) {
	query := `
		SELECT r.name
		FROM sys.server_role_members rm
		INNER JOIN sys.server_principals r ON rm.role_principal_id = r.principal_id
		INNER JOIN sys.server_principals m ON rm.member_principal_id = m.principal_id
		WHERE m.name = SYSTEM_USER
	`

	rows, err := conn.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			continue
		}
		roles = append(roles, role)
	}

	return roles, nil
}

// getDatabaseRoles gets all database roles for current user in a database
func getDatabaseRoles(conn *Connection, database string) ([]string, error) {
	query := fmt.Sprintf(`
		USE %s;
		SELECT r.name
		FROM sys.database_role_members rm
		INNER JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id
		INNER JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id
		WHERE m.name = USER_NAME()
	`, database)

	rows, err := conn.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			continue
		}
		roles = append(roles, role)
	}

	return roles, nil
}

// getTrustworthyDatabases gets all trustworthy databases (required for some impersonation)
func getTrustworthyDatabases(conn *Connection) ([]string, error) {
	query := "SELECT name FROM sys.databases WHERE is_trustworthy_on = 1"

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

// checkLoginIsSysadmin checks if a specific login has sysadmin role
func checkLoginIsSysadmin(conn *Connection, loginName string) (bool, error) {
	query := fmt.Sprintf("SELECT IS_SRVROLEMEMBER('sysadmin', '%s')", sanitizeCommand(loginName))

	var isSysadmin sql.NullInt64
	err := conn.QueryRow(query).Scan(&isSysadmin)
	if err != nil {
		return false, err
	}

	if !isSysadmin.Valid {
		return false, nil
	}

	return isSysadmin.Int64 == 1, nil
}

// displayError shows error with helpful context
func displayError(err error, context string) {
	isPermError, isXPCmdError, msg := parseSQLError(err)

	if isPermError {
		output.PrintError("Permission denied: %s", context)
		output.PrintVerbose("Details: %s", msg)
		output.PrintInfo("Try using impersonation or a different account")
	} else if isXPCmdError {
		output.PrintWarning("xp_cmdshell is disabled: %s", context)
		output.PrintInfo("Attempting to enable it requires sysadmin privileges")
	} else {
		output.PrintError("%s: %v", context, err)
	}
}

// buildConnectionString builds a MSSQL connection string
func buildConnectionString(domain, username, password, hostname string, port int, database string) string {
	if port == 0 {
		port = 1433
	}
	if database == "" {
		database = "master"
	}

	user := username
	if domain != "" {
		user = domain + "\\" + username
	}
	q := url.Values{}
	q.Set("database", database)
	q.Set("connection timeout", "5")
	q.Set("dial timeout", "5")
	u := &url.URL{
		Scheme:   "sqlserver",
		User:     url.UserPassword(user, password),
		Host:     fmt.Sprintf("%s:%d", hostname, port),
		RawQuery: q.Encode(),
	}
	return u.String()
}
