package kerberos

import (
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
)

func TestGetEncryptionTypeString(t *testing.T) {
	cases := []struct {
		name     string
		etype    int32
		want     string
		contains bool // when true, just check the string contains want (for "Unknown" with id)
	}{
		{name: "rc4", etype: etypeID.RC4_HMAC, want: "RC4-HMAC"},
		{name: "aes128", etype: etypeID.AES128_CTS_HMAC_SHA1_96, want: "AES128"},
		{name: "aes256", etype: etypeID.AES256_CTS_HMAC_SHA1_96, want: "AES256"},
		{name: "unknown", etype: 0x7fff, want: "Unknown", contains: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := GetEncryptionTypeString(tc.etype)
			if tc.contains {
				if !strings.Contains(got, tc.want) {
					t.Errorf("GetEncryptionTypeString(%d) = %q, want substring %q", tc.etype, got, tc.want)
				}
				return
			}
			if got != tc.want {
				t.Errorf("GetEncryptionTypeString(%d) = %q, want %q", tc.etype, got, tc.want)
			}
		})
	}
}
