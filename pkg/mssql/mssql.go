package mssql

import (
	"database/sql"
	"fmt"
	"net/url"
	"runtime"

	_ "github.com/microsoft/go-mssqldb"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/internal/output"
)

// SQLServer represents a MSSQL server instance
type SQLServer struct {
	Hostname        string
	Instance        string
	Port            int
	SPN             string
	ServiceAccount  string
	Version         string
	IsReachable     bool
	HasSysadmin     bool
	CurrentUser     string
	CurrentDatabase string
}

// LinkedServer represents a SQL Server linked server configuration
type LinkedServer struct {
	Name          string
	Product       string
	Provider      string
	DataSource    string
	Catalog       string
	LocalLogin    string
	RemoteLogin   string
	IsSelfMapping bool
}

// ImpersonationTarget represents an impersonatable login or user
type ImpersonationTarget struct {
	Name           string
	Type           string // "LOGIN" or "USER"
	IsSysadmin     bool
	ServerRoles    []string
	DatabaseRoles  []string
	CanEnableXPCmd bool
}

// PrivilegeInfo represents current user's privilege status
type PrivilegeInfo struct {
	CurrentLogin      string
	CurrentUser       string
	IsSysadmin        bool
	ServerRoles       []string
	DatabaseRoles     []string
	XPCmdshellEnabled bool
	CanEnableXPCmd    bool
	TrustworthyDBs    []string
}

// CommandResult represents the result of a command execution
type CommandResult struct {
	Output      []string
	Success     bool
	Error       error
	ExecutedAs  string
	ServerChain []string // For linked server chains
}

// Connection represents a MSSQL database connection
type Connection struct {
	Server   string
	Port     int
	Database string
	conn     *sql.DB
	ctx      *auth.Context
}

// Connect establishes a connection to MSSQL server
func Connect(hostname string, port int, database string) (*Connection, error) {
	ctx := auth.GetContext()
	if ctx == nil {
		return nil, fmt.Errorf("not connected to domain")
	}

	if port == 0 {
		port = 1433
	}
	if database == "" {
		database = "master"
	}

	var connString string

	// Determine authentication method
	// If Password is empty, use integrated authentication (SSPI/Kerberos)
	if ctx.Password == "" {
		// Integrated authentication
		if runtime.GOOS == "windows" {
			// Windows: Use SSPI (Windows Integrated Authentication)
			connString = fmt.Sprintf("sqlserver://%s:%d?database=%s&connection+timeout=5&dial+timeout=5&authenticator=winsspi",
				hostname, port, database)
			output.PrintVerbose("Connecting to %s:%d (Windows Integrated Auth)", hostname, port)
		} else {
			// Linux/Mac: Use Kerberos
			connString = fmt.Sprintf("sqlserver://%s:%d?database=%s&connection+timeout=5&dial+timeout=5&authenticator=krb5",
				hostname, port, database)
			output.PrintVerbose("Connecting to %s:%d (Kerberos Auth)", hostname, port)
		}
	} else {
		// Explicit username/password authentication. Build with net/url so the
		// userinfo is percent-encoded — a bare DOMAIN\user:P@ss! breaks the URL
		// parser (the '\', '@', etc. are invalid in raw userinfo).
		user := ctx.Username
		if ctx.Domain != "" {
			user = ctx.Domain + "\\" + ctx.Username
		}
		q := url.Values{}
		q.Set("database", database)
		q.Set("connection timeout", "30")
		q.Set("dial timeout", "30")
		u := &url.URL{
			Scheme:   "sqlserver",
			User:     url.UserPassword(user, ctx.Password),
			Host:     fmt.Sprintf("%s:%d", hostname, port),
			RawQuery: q.Encode(),
		}
		connString = u.String()
		output.PrintVerbose("Connecting to %s:%d (Username/Password Auth)", hostname, port)
	}

	db, err := sql.Open("sqlserver", connString)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection: %w", err)
	}

	// Test connection
	err = db.Ping()
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to connect: %w", err)
	}

	return &Connection{
		Server:   hostname,
		Port:     port,
		Database: database,
		conn:     db,
		ctx:      ctx,
	}, nil
}

// Close closes the connection
func (c *Connection) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}

// Query executes a SQL query and returns results
func (c *Connection) Query(query string) (*sql.Rows, error) {
	return c.conn.Query(query)
}

// Execute executes a SQL statement
func (c *Connection) Execute(statement string) error {
	_, err := c.conn.Exec(statement)
	return err
}

// QuerySingle executes a query and returns a single string result
func (c *Connection) QuerySingle(query string) (string, error) {
	var result string
	err := c.conn.QueryRow(query).Scan(&result)
	return result, err
}

// QueryStrings executes a query and returns all results as string slice
func (c *Connection) QueryStrings(query string) ([]string, error) {
	rows, err := c.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []string
	for rows.Next() {
		var result string
		if err := rows.Scan(&result); err != nil {
			continue
		}
		results = append(results, result)
	}

	return results, nil
}

// QueryRow executes a query expected to return at most one row
func (c *Connection) QueryRow(query string) *sql.Row {
	return c.conn.QueryRow(query)
}
