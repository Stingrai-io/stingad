package smb

import "testing"

func TestUTF16LERoundTrip(t *testing.T) {
	cases := []string{
		"",
		"hello",
		"WORKGROUP",
		"héllo", // accented
		"日本語",   // CJK
		"ASCII$()",
	}
	for _, s := range cases {
		encoded := encodeUTF16LE(s)
		if len(encoded)%2 != 0 {
			t.Errorf("encodeUTF16LE(%q) produced odd byte length %d", s, len(encoded))
			continue
		}
		// decodeUTF16LE expects bytes with no null terminator; encodeUTF16LE doesn't add one.
		// Append two zero bytes to simulate a null-terminated UTF-16LE buffer.
		decoded := decodeUTF16LE(append(encoded, 0, 0))
		if decoded != s {
			t.Errorf("UTF-16LE round-trip: input %q, got %q", s, decoded)
		}
	}
}

func TestDecodeUTF16LEOddLength(t *testing.T) {
	if got := decodeUTF16LE([]byte{0x41, 0x00, 0x42}); got != "" {
		t.Errorf("decodeUTF16LE with odd length should return empty string, got %q", got)
	}
}
