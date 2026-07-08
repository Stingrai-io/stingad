package bloodhound

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWriteEnvelope_SharpHoundSchema confirms the JSON shape matches what
// BloodHound CE expects: top-level {data:[], meta:{type,count,version,methods}}.
func TestWriteEnvelope_SharpHoundSchema(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test_users.json")

	in := []any{
		bhUser{
			ObjectIdentifier: "S-1-5-21-1-2-3-1000",
			Properties:       userProps{Name: "ALICE@CORP.LOCAL", Domain: "CORP.LOCAL"},
		},
	}
	if err := writeEnvelope(path, "users", in); err != nil {
		t.Fatalf("writeEnvelope: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("envelope must be valid JSON: %v", err)
	}

	dataField, ok := decoded["data"].([]any)
	if !ok {
		t.Fatalf("envelope missing data array, got %T", decoded["data"])
	}
	if len(dataField) != 1 {
		t.Errorf("data length = %d, want 1", len(dataField))
	}

	metaField, ok := decoded["meta"].(map[string]any)
	if !ok {
		t.Fatalf("envelope missing meta object, got %T", decoded["meta"])
	}
	for _, k := range []string{"type", "count", "version", "methods"} {
		if _, present := metaField[k]; !present {
			t.Errorf("meta.%s missing", k)
		}
	}
	if metaField["type"].(string) != "users" {
		t.Errorf("meta.type = %v, want users", metaField["type"])
	}
	if int(metaField["version"].(float64)) != jsonVersion {
		t.Errorf("meta.version = %v, want %d", metaField["version"], jsonVersion)
	}
}

func TestADTimeToUnix(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int64
	}{
		{"empty is zero", "", 0},
		{"zero is zero", "0", 0},
		{"never sentinel maps to -1", "9223372036854775807", -1},
		{"unparseable defaults to 0", "garbage", 0},
		// 131591520000000000 = 2017-12-31T00:00:00Z in AD FILETIME (100-ns intervals since 1601-01-01)
		{"real timestamp", "131591520000000000", 1514678400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := adTimeToUnix(tc.in); got != tc.want {
				t.Errorf("adTimeToUnix(%q) = %d, want %d", tc.in, got, tc.want)
			}
		})
	}
}

func TestEmptyEdgeSet(t *testing.T) {
	got := emptyEdgeSet()
	if got.Collected {
		t.Errorf("emptyEdgeSet.Collected should be false")
	}
	if got.Results == nil {
		t.Errorf("emptyEdgeSet.Results must be empty slice (not nil) — BloodHound rejects null arrays")
	}
	if !strings.Contains(got.FailureReason, "not-yet-implemented") {
		t.Errorf("emptyEdgeSet.FailureReason should mention not-yet-implemented, got %q", got.FailureReason)
	}
}
