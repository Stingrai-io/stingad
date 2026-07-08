package shadow

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/google/uuid"
)

// TestEncodeKeyCredentialFormat locks the KEYCREDENTIALLINK_BLOB wire format
// (MS-ADTS 2.2.20.2, as produced by impacket/DSInternals). Getting any of these
// wrong yields a credential the DC stores but PKINIT cannot use.
func TestEncodeKeyCredentialFormat(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	dev := uuid.New()

	blob, err := EncodeKeyCredential(key, dev)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	// Version DWORD = 0x00000200, little-endian.
	if got := binary.LittleEndian.Uint32(blob[:4]); got != keyCredentialVersion {
		t.Fatalf("version = 0x%08X, want 0x%08X", got, keyCredentialVersion)
	}

	kc, err := DecodeKeyCredential(blob)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	// KeyMaterial must be a BCRYPT_RSAPUBLIC_BLOB ("RSA1").
	if !bytes.HasPrefix(kc.KeyMaterial, []byte("RSA1")) {
		t.Errorf("KeyMaterial does not start with RSA1 magic: % x", kc.KeyMaterial[:4])
	}
	// KeyID = SHA256(KeyMaterial value).
	wantKeyID := sha256.Sum256(kc.KeyMaterial)
	if !bytes.Equal(kc.KeyID, wantKeyID[:]) {
		t.Errorf("KeyID != SHA256(KeyMaterial)")
	}
	// KeyHash = SHA256(all property entries after it). Rebuild props and compare.
	devBytes, _ := dev.MarshalBinary()
	props := new(bytes.Buffer)
	props.Write(packEntry(entryKeyMaterial, kc.KeyMaterial))
	props.Write(packEntry(entryKeyUsage, []byte{0x01}))
	props.Write(packEntry(entryKeySource, []byte{0x00}))
	props.Write(packEntry(entryDeviceID, devBytes))
	props.Write(packEntry(entryCustomKeyInfo, []byte{0x01, 0x02}))
	ct := make([]byte, 8)
	binary.LittleEndian.PutUint64(ct, kc.KeyCreationTime)
	props.Write(packEntry(entryCreationTime, ct))
	wantHash := sha256.Sum256(props.Bytes())
	if !bytes.Equal(kc.KeyHash, wantHash[:]) {
		t.Errorf("KeyHash != SHA256(properties)")
	}

	// Decoded scalar fields.
	if kc.KeyUsage != 1 {
		t.Errorf("KeyUsage = %d, want 1 (NGC)", kc.KeyUsage)
	}
	if kc.KeySource != 0 {
		t.Errorf("KeySource = %d, want 0 (AD)", kc.KeySource)
	}
	if kc.DeviceID != dev {
		t.Errorf("DeviceID round-trip = %s, want %s", kc.DeviceID, dev)
	}
	if !bytes.Equal(kc.CustomKeyInfo, []byte{0x01, 0x02}) {
		t.Errorf("CustomKeyInfo = % x, want 01 02", kc.CustomKeyInfo)
	}
}

func TestFileTimeRoundTrip(t *testing.T) {
	cases := []time.Time{
		time.Unix(0, 0).UTC(),                            // Unix epoch
		time.Date(2026, 5, 28, 14, 0, 0, 0, time.UTC),    // a date today (roughly)
		time.Date(2100, 12, 31, 23, 59, 59, 0, time.UTC), // future
		time.Date(2024, 2, 29, 12, 0, 0, 0, time.UTC),    // leap day
	}
	for _, in := range cases {
		ft := timeToFileTime(in)
		got := fileTimeToTime(ft).UTC()
		if !got.Equal(in) {
			t.Errorf("FILETIME round-trip: input %v, got %v (filetime=%d)", in, got, ft)
		}
	}
}

func TestFileTimeBelowEpoch(t *testing.T) {
	// Any value below the Windows-epoch offset must collapse to the zero time.
	got := fileTimeToTime(0)
	if !got.IsZero() {
		t.Errorf("fileTimeToTime(0) = %v, want zero time", got)
	}
}
