package shadow

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"time"

	"github.com/google/uuid"
)

// msDS-KeyCredentialLink blob (KEYCREDENTIALLINK_BLOB, MS-ADTS 2.2.20.2).
//
// Layout:  Version (uint32 LE = 0x00000200)  followed by a flat sequence of
// TLV entries, each:  Length (uint16 LE) | Identifier (uint8) | Value[Length].
//
// Entry order on the wire is: KeyID(0x1), KeyHash(0x2), then the "properties"
// KeyMaterial(0x3), KeyUsage(0x4), KeySource(0x5), DeviceId(0x6),
// CustomKeyInformation(0x7), KeyCreationTime(0x9). KeyID/KeyHash come first but
// are derived from the properties that follow them.
//
// This matches impacket's shadow_credentials.KeyCredential / DSInternals, which
// is what Rubeus, certipy, and the DC's NGC validation expect. (A DER public key
// or a flat non-TLV struct is rejected by a 2016+ DFL DC and is unusable for
// PKINIT.)
const (
	entryKeyID         = 0x01 // SHA256 of the KeyMaterial value
	entryKeyHash       = 0x02 // SHA256 of all entries after this one (0x3..0x9)
	entryKeyMaterial   = 0x03 // BCRYPT_RSAPUBLIC_BLOB ("RSA1")
	entryKeyUsage      = 0x04 // 1 byte: 0x01 = NGC
	entryKeySource     = 0x05 // 1 byte: 0x00 = AD
	entryDeviceID      = 0x06 // 16-byte GUID
	entryCustomKeyInfo = 0x07 // version(1) | flags(1)
	entryLastLogonTime = 0x08 // FILETIME (optional, not emitted)
	entryCreationTime  = 0x09 // FILETIME
)

const keyCredentialVersion = 0x00000200

// KeyCredential is a parsed view of a KEYCREDENTIALLINK_BLOB (used by List).
type KeyCredential struct {
	Version                     uint32
	KeyID                       []byte
	KeyHash                     []byte
	KeyMaterial                 []byte
	KeyUsage                    uint32
	KeySource                   uint32
	DeviceID                    uuid.UUID
	CustomKeyInfo               []byte
	KeyApproximateLastLogonTime uint64
	KeyCreationTime             uint64
}

// bcryptRSAPublicBlob serializes an RSA public key as a BCRYPT_RSAPUBLIC_BLOB:
//
//	"RSA1" | BitLength(u32 LE) | cbPublicExp(u32 LE) | cbModulus(u32 LE) |
//	cbPrime1(=0) | cbPrime2(=0) | PublicExponent(BE) | Modulus(BE)
func bcryptRSAPublicBlob(pub *rsa.PublicKey) []byte {
	exp := big.NewInt(int64(pub.E)).Bytes() // big-endian, minimal length
	mod := pub.N.Bytes()                    // big-endian, minimal length

	buf := new(bytes.Buffer)
	buf.WriteString("RSA1")
	binary.Write(buf, binary.LittleEndian, uint32(pub.N.BitLen()))
	binary.Write(buf, binary.LittleEndian, uint32(len(exp)))
	binary.Write(buf, binary.LittleEndian, uint32(len(mod)))
	binary.Write(buf, binary.LittleEndian, uint32(0)) // cbPrime1
	binary.Write(buf, binary.LittleEndian, uint32(0)) // cbPrime2
	buf.Write(exp)
	buf.Write(mod)
	return buf.Bytes()
}

// packEntry emits one TLV entry: Length(u16 LE) | Identifier(u8) | Value.
func packEntry(id byte, value []byte) []byte {
	out := make([]byte, 0, 3+len(value))
	out = append(out, byte(len(value)), byte(len(value)>>8))
	out = append(out, id)
	return append(out, value...)
}

// EncodeKeyCredential builds a KEYCREDENTIALLINK_BLOB from an RSA key, ready to
// be wrapped in a DN-Binary value and written to msDS-KeyCredentialLink.
func EncodeKeyCredential(privateKey *rsa.PrivateKey, deviceID uuid.UUID) ([]byte, error) {
	keyMaterial := bcryptRSAPublicBlob(&privateKey.PublicKey)

	devBytes, err := deviceID.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal device id: %w", err)
	}

	creationTime := make([]byte, 8)
	binary.LittleEndian.PutUint64(creationTime, timeToFileTime(time.Now()))

	// Properties = entries 0x3..0x9 (KeyHash is computed over exactly these bytes).
	props := new(bytes.Buffer)
	props.Write(packEntry(entryKeyMaterial, keyMaterial))
	props.Write(packEntry(entryKeyUsage, []byte{0x01}))  // NGC
	props.Write(packEntry(entryKeySource, []byte{0x00})) // AD
	props.Write(packEntry(entryDeviceID, devBytes))
	props.Write(packEntry(entryCustomKeyInfo, []byte{0x01, 0x02}))
	props.Write(packEntry(entryCreationTime, creationTime))

	keyID := sha256.Sum256(keyMaterial)
	keyHash := sha256.Sum256(props.Bytes())

	out := new(bytes.Buffer)
	binary.Write(out, binary.LittleEndian, uint32(keyCredentialVersion))
	out.Write(packEntry(entryKeyID, keyID[:]))
	out.Write(packEntry(entryKeyHash, keyHash[:]))
	out.Write(props.Bytes())
	return out.Bytes(), nil
}

// DecodeKeyCredential parses a KEYCREDENTIALLINK_BLOB (Version + TLV entries).
func DecodeKeyCredential(data []byte) (*KeyCredential, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("data too short for KeyCredential")
	}

	kc := &KeyCredential{Version: binary.LittleEndian.Uint32(data[:4])}

	for i := 4; i+3 <= len(data); {
		l := int(binary.LittleEndian.Uint16(data[i : i+2]))
		id := data[i+2]
		i += 3
		if i+l > len(data) {
			return nil, fmt.Errorf("truncated entry 0x%02x", id)
		}
		val := data[i : i+l]
		i += l

		switch id {
		case entryKeyID:
			kc.KeyID = val
		case entryKeyHash:
			kc.KeyHash = val
		case entryKeyMaterial:
			kc.KeyMaterial = val
		case entryKeyUsage:
			if l >= 1 {
				kc.KeyUsage = uint32(val[0])
			}
		case entryKeySource:
			if l >= 1 {
				kc.KeySource = uint32(val[0])
			}
		case entryDeviceID:
			if l == 16 {
				if g, err := uuid.FromBytes(val); err == nil {
					kc.DeviceID = g
				}
			}
		case entryCustomKeyInfo:
			kc.CustomKeyInfo = val
		case entryLastLogonTime:
			if l == 8 {
				kc.KeyApproximateLastLogonTime = binary.LittleEndian.Uint64(val)
			}
		case entryCreationTime:
			if l == 8 {
				kc.KeyCreationTime = binary.LittleEndian.Uint64(val)
			}
		}
	}

	return kc, nil
}

// timeToFileTime converts Go time to Windows FILETIME (100-nanosecond intervals since Jan 1, 1601)
func timeToFileTime(t time.Time) uint64 {
	// Windows epoch: January 1, 1601
	// Unix epoch: January 1, 1970
	// Difference: 11644473600 seconds
	const epochDifference = 116444736000000000 // in 100-nanosecond intervals

	unixNano := t.UnixNano()
	// Convert nanoseconds to 100-nanosecond intervals
	intervals := uint64(unixNano / 100)
	// Add the epoch difference
	return intervals + epochDifference
}

// fileTimeToTime converts Windows FILETIME to Go time
func fileTimeToTime(ft uint64) time.Time {
	const epochDifference = 116444736000000000

	if ft < epochDifference {
		return time.Time{}
	}

	unixIntervals := ft - epochDifference
	unixNano := int64(unixIntervals * 100)

	return time.Unix(0, unixNano)
}

// String returns a human-readable description of the KeyCredential.
func (kc *KeyCredential) String() string {
	keyIDPreview := kc.KeyID
	if len(keyIDPreview) > 8 {
		keyIDPreview = keyIDPreview[:8]
	}

	return fmt.Sprintf(
		"Device ID: %s\n"+
			"  Created: %s\n"+
			"  Version: 0x%08X\n"+
			"  Key Usage: %d (NGC)\n"+
			"  Key Source: %d (AD)\n"+
			"  Key ID: %x...\n",
		kc.DeviceID.String(),
		fileTimeToTime(kc.KeyCreationTime).Format("2006-01-02 15:04:05"),
		kc.Version,
		kc.KeyUsage,
		kc.KeySource,
		keyIDPreview,
	)
}
