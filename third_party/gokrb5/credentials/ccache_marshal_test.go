package credentials

import (
	"bytes"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
)

// TestCCacheMarshalRoundTrip confirms Marshal produces bytes that Unmarshal
// (the upstream parser) reads back identically — i.e. the writer is a correct
// inverse of the reader, so impacket/NetExec/certipy can consume our caches.
func TestCCacheMarshalRoundTrip(t *testing.T) {
	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "Administrator")
	server := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "cifs/dc01.corp.local")
	key := types.EncryptionKey{KeyType: 23, KeyValue: bytes.Repeat([]byte{0xAB}, 16)}
	ticket := bytes.Repeat([]byte{0x61}, 64)

	cred := NewCCacheCredential("CORP.LOCAL", client, "CORP.LOCAL", server, key, ticket)
	cred.AuthTime = time.Unix(1700000000, 0)
	cred.StartTime = time.Unix(1700000000, 0)
	cred.EndTime = time.Unix(1700036000, 0)
	cred.RenewTill = time.Unix(1700600000, 0)
	cred.TicketFlags = types.NewKrbFlags()
	cred.TicketFlags.Bytes = []byte{0x40, 0x25, 0x00, 0x00}

	blob, err := NewCCache("CORP.LOCAL", client, cred).Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got CCache
	if err := got.Unmarshal(blob); err != nil {
		t.Fatalf("unmarshal own output: %v", err)
	}

	if got.Version != 4 {
		t.Errorf("version = %d, want 4", got.Version)
	}
	if got.DefaultPrincipal.Realm != "CORP.LOCAL" ||
		got.DefaultPrincipal.PrincipalName.PrincipalNameString() != "Administrator" {
		t.Errorf("default principal mismatch: %+v", got.DefaultPrincipal)
	}
	if len(got.Credentials) != 1 {
		t.Fatalf("got %d credentials, want 1", len(got.Credentials))
	}
	c := got.Credentials[0]
	if c.Server.PrincipalName.PrincipalNameString() != "cifs/dc01.corp.local" {
		t.Errorf("server = %s", c.Server.PrincipalName.PrincipalNameString())
	}
	if c.Key.KeyType != 23 || !bytes.Equal(c.Key.KeyValue, key.KeyValue) {
		t.Errorf("key mismatch: type=%d", c.Key.KeyType)
	}
	if !bytes.Equal(c.Ticket, ticket) {
		t.Errorf("ticket bytes mismatch")
	}
	if !c.EndTime.Equal(time.Unix(1700036000, 0)) {
		t.Errorf("endtime = %v", c.EndTime)
	}
	if !bytes.Equal(c.TicketFlags.Bytes, []byte{0x40, 0x25, 0x00, 0x00}) {
		t.Errorf("ticket flags = % x", c.TicketFlags.Bytes)
	}
}
