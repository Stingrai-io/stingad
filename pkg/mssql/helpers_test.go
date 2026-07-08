package mssql

import "testing"

func TestFormatServerName(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"sql01.corp.local", "sql01"},
		{"sql01", "sql01"},
		{"db.example.com", "db"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := formatServerName(tc.in); got != tc.want {
			t.Errorf("formatServerName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeCommand(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"hello", "hello"},
		{"O'Brien", "O''Brien"},
		{"a'b'c", "a''b''c"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := sanitizeCommand(tc.in); got != tc.want {
			t.Errorf("sanitizeCommand(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseMSSQLSPN(t *testing.T) {
	cases := []struct {
		name         string
		spn          string
		wantHost     string
		wantInstance string
		wantPort     int
	}{
		{
			name:     "host and explicit port",
			spn:      "MSSQLSvc/sql01.corp.local:1433",
			wantHost: "sql01",
			wantPort: 1433,
		},
		{
			name:         "host and named instance",
			spn:          "MSSQLSvc/sql01.corp.local:SQLEXPRESS",
			wantHost:     "sql01",
			wantInstance: "SQLEXPRESS",
			wantPort:     0,
		},
		{
			name:     "host without port defaults to 1433",
			spn:      "MSSQLSvc/sql01.corp.local",
			wantHost: "sql01",
			wantPort: 1433,
		},
		{
			name: "non-MSSQL SPN is rejected",
			spn:  "HTTP/web.corp.local",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotHost, gotInstance, gotPort := parseMSSQLSPN(tc.spn)
			if gotHost != tc.wantHost {
				t.Errorf("host = %q, want %q", gotHost, tc.wantHost)
			}
			if gotInstance != tc.wantInstance {
				t.Errorf("instance = %q, want %q", gotInstance, tc.wantInstance)
			}
			if gotPort != tc.wantPort {
				t.Errorf("port = %d, want %d", gotPort, tc.wantPort)
			}
		})
	}
}
