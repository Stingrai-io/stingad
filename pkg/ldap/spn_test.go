package ldap

import "testing"

func TestParseSPN(t *testing.T) {
	cases := []struct {
		name         string
		spn          string
		wantService  string
		wantHostname string
	}{
		{
			name:         "service with host and port",
			spn:          "MSSQLSvc/sql01.corp.local:1433",
			wantService:  "MSSQLSvc",
			wantHostname: "sql01.corp.local",
		},
		{
			name:         "service with host only",
			spn:          "HTTP/web.corp.local",
			wantService:  "HTTP",
			wantHostname: "web.corp.local",
		},
		{
			name:         "service with named instance",
			spn:          "MSSQLSvc/db.corp.local:SQLEXPRESS",
			wantService:  "MSSQLSvc",
			wantHostname: "db.corp.local",
		},
		{
			name:         "service without slash",
			spn:          "kadmin",
			wantService:  "kadmin",
			wantHostname: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotService, gotHostname := parseSPN(tc.spn)
			if gotService != tc.wantService {
				t.Errorf("parseSPN(%q) service = %q, want %q", tc.spn, gotService, tc.wantService)
			}
			if gotHostname != tc.wantHostname {
				t.Errorf("parseSPN(%q) hostname = %q, want %q", tc.spn, gotHostname, tc.wantHostname)
			}
		})
	}
}

func TestGetFunctionalLevelName(t *testing.T) {
	cases := []struct {
		level string
		want  string
	}{
		{"0", "Windows 2000"},
		{"2", "Windows Server 2003"},
		{"4", "Windows Server 2008 R2"},
		{"7", "Windows Server 2016"},
	}
	for _, tc := range cases {
		if got := getFunctionalLevelName(tc.level); got != tc.want {
			t.Errorf("getFunctionalLevelName(%q) = %q, want %q", tc.level, got, tc.want)
		}
	}
	if got := getFunctionalLevelName("99"); got == "" {
		t.Errorf("getFunctionalLevelName(\"99\") returned empty; expected non-empty fallback")
	}
}
