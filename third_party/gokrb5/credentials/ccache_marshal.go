package credentials

// Marshal support for CCache (version 4, big-endian) — the inverse of
// Unmarshal in ccache.go. Not part of upstream gokrb5; added for StingAD so
// S4U / forged tickets can be written to a krb5 credential cache consumable by
// impacket (-k), NetExec, certipy, etc.

import (
	"bytes"
	"encoding/binary"

	"github.com/jcmturner/gokrb5/v8/types"
)

// Marshal serialises the CCache as a version-4 credential cache file.
func (c *CCache) Marshal() ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteByte(0x05) // always 5
	buf.WriteByte(0x04) // version 4
	// Empty header (no optional fields such as KDC offset).
	binary.Write(buf, binary.BigEndian, uint16(0))

	writeCCachePrincipal(buf, c.DefaultPrincipal)
	for _, cred := range c.Credentials {
		writeCCacheCredential(buf, cred)
	}
	return buf.Bytes(), nil
}

func writeCCachePrincipal(buf *bytes.Buffer, p principal) {
	binary.Write(buf, binary.BigEndian, p.PrincipalName.NameType)
	binary.Write(buf, binary.BigEndian, uint32(len(p.PrincipalName.NameString)))
	writeCCacheData(buf, []byte(p.Realm))
	for _, comp := range p.PrincipalName.NameString {
		writeCCacheData(buf, []byte(comp))
	}
}

func writeCCacheCredential(buf *bytes.Buffer, cred *Credential) {
	writeCCachePrincipal(buf, cred.Client)
	writeCCachePrincipal(buf, cred.Server)

	// Keyblock: keytype (uint16) then key data.
	binary.Write(buf, binary.BigEndian, uint16(cred.Key.KeyType))
	writeCCacheData(buf, cred.Key.KeyValue)

	binary.Write(buf, binary.BigEndian, uint32(cred.AuthTime.Unix()))
	binary.Write(buf, binary.BigEndian, uint32(cred.StartTime.Unix()))
	binary.Write(buf, binary.BigEndian, uint32(cred.EndTime.Unix()))
	binary.Write(buf, binary.BigEndian, uint32(cred.RenewTill.Unix()))

	if cred.IsSKey {
		buf.WriteByte(1)
	} else {
		buf.WriteByte(0)
	}

	// Ticket flags: exactly 4 bytes.
	flags := make([]byte, 4)
	copy(flags, cred.TicketFlags.Bytes)
	buf.Write(flags)

	binary.Write(buf, binary.BigEndian, uint32(len(cred.Addresses)))
	for _, a := range cred.Addresses {
		binary.Write(buf, binary.BigEndian, uint16(a.AddrType))
		writeCCacheData(buf, a.Address)
	}

	binary.Write(buf, binary.BigEndian, uint32(len(cred.AuthData)))
	for _, ad := range cred.AuthData {
		binary.Write(buf, binary.BigEndian, uint16(ad.ADType))
		writeCCacheData(buf, ad.ADData)
	}

	writeCCacheData(buf, cred.Ticket)
	writeCCacheData(buf, cred.SecondTicket)
}

func writeCCacheData(buf *bytes.Buffer, b []byte) {
	binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}

// NewCCacheCredential exposes the unexported principal/Credential plumbing so
// callers outside this package can assemble a cache entry from a service ticket.
func NewCCacheCredential(clientRealm string, clientName types.PrincipalName, serverRealm string, serverName types.PrincipalName, key types.EncryptionKey, ticket []byte) *Credential {
	return &Credential{
		Client: principal{Realm: clientRealm, PrincipalName: clientName},
		Server: principal{Realm: serverRealm, PrincipalName: serverName},
		Key:    key,
		Ticket: ticket,
	}
}

// NewCCache builds a CCache with the given default client principal and creds.
func NewCCache(clientRealm string, clientName types.PrincipalName, creds ...*Credential) *CCache {
	return &CCache{
		Version:          4,
		DefaultPrincipal: principal{Realm: clientRealm, PrincipalName: clientName},
		Credentials:      creds,
	}
}
