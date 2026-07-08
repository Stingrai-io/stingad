package ldap

import (
	"encoding/binary"
	"fmt"
)

// FormatSID converts the on-the-wire binary representation of a SID into the
// canonical `S-1-5-...` string format. Returns the literal "Invalid SID" if
// the byte slice is too short to contain a SID header.
func FormatSID(sidBytes []byte) string {
	if len(sidBytes) < 8 {
		return "Invalid SID"
	}

	revision := sidBytes[0]
	subAuthCount := int(sidBytes[1])

	authority := uint64(sidBytes[2])<<40 | uint64(sidBytes[3])<<32 |
		uint64(sidBytes[4])<<24 | uint64(sidBytes[5])<<16 |
		uint64(sidBytes[6])<<8 | uint64(sidBytes[7])

	sid := fmt.Sprintf("S-%d-%d", revision, authority)
	for i := 0; i < subAuthCount && (8+i*4+4) <= len(sidBytes); i++ {
		offset := 8 + i*4
		subAuth := binary.LittleEndian.Uint32(sidBytes[offset : offset+4])
		sid += fmt.Sprintf("-%d", subAuth)
	}
	return sid
}
