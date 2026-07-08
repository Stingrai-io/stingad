package smb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/hirochachacha/go-smb2"
)

// DCERPC/RPC structures and constants for NetSessionEnum

const (
	// DCERPC packet types
	dcerpcTypeRequest  = 0x00
	dcerpcTypeBind     = 0x0b
	dcerpcTypeBindAck  = 0x0c
	dcerpcTypeResponse = 0x02

	// SRVSVC UUID and version
	srvsvcUUID    = "\x4b\x32\x4f\xc8\x16\x70\x01\xd3\x12\x78\x5a\x47\xbf\x6e\xe1\x88"
	srvsvcVersion = 3

	// NetSessEnum opnum
	netSessEnumOpnum = 12
)

// SessionInfo10 represents SESSION_INFO_10 structure from MS-SRVS
type SessionInfo10 struct {
	ClientName string
	UserName   string
	Time       uint32
	IdleTime   uint32
}

// NetSessionEnumRPC performs NetSessionEnum via DCERPC over SMB
func NetSessionEnumRPC(host string, username string, password string, hash string, domain string) ([]*SessionInfo10, error) {
	// Connect to SMB
	addr := fmt.Sprintf("%s:445", host)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to %s: %w", host, err)
	}
	defer conn.Close()

	// SMB2 negotiation and authentication
	d := &smb2.Dialer{
		Initiator: newNTLMInitiator(username, password, hash, domain),
	}

	session, err := d.Dial(conn)
	if err != nil {
		return nil, fmt.Errorf("SMB authentication failed: %w", err)
	}
	defer session.Logoff()

	// Connect to IPC$ share
	fs, err := session.Mount("IPC$")
	if err != nil {
		return nil, fmt.Errorf("failed to mount IPC$: %w", err)
	}
	defer fs.Umount()

	// Open the SRVSVC named pipe
	pipe, err := fs.OpenFile("srvsvc", 0, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to open srvsvc pipe: %w", err)
	}
	defer pipe.Close()

	// Perform DCERPC bind
	if err := dcerpcBind(pipe); err != nil {
		return nil, fmt.Errorf("DCERPC bind failed: %w", err)
	}

	// Call NetSessionEnum
	sessions, err := netSessionEnumCall(pipe, host)
	if err != nil {
		return nil, fmt.Errorf("NetSessionEnum call failed: %w", err)
	}

	return sessions, nil
}

// dcerpcBind performs DCERPC bind to SRVSVC interface
func dcerpcBind(pipe *smb2.File) error {
	// Build DCERPC Bind PDU
	// This is a simplified bind request for SRVSVC
	bindPDU := buildDCERPCBind()

	// Write bind request
	_, err := pipe.Write(bindPDU)
	if err != nil {
		return fmt.Errorf("failed to write bind: %w", err)
	}

	// Read bind ack
	response := make([]byte, 4096)
	n, err := pipe.Read(response)
	if err != nil {
		return fmt.Errorf("failed to read bind ack: %w", err)
	}

	// Verify bind ack (simplified validation)
	if n < 16 || response[2] != dcerpcTypeBindAck {
		return fmt.Errorf("invalid bind ack response")
	}

	return nil
}

// buildDCERPCBind constructs a DCERPC Bind PDU for SRVSVC
func buildDCERPCBind() []byte {
	buf := new(bytes.Buffer)

	// DCERPC header
	buf.WriteByte(5)                                           // RPC version
	buf.WriteByte(0)                                           // RPC version minor
	buf.WriteByte(dcerpcTypeBind)                              // Packet type: Bind
	buf.WriteByte(0x03)                                        // Flags: PFC_FIRST_FRAG | PFC_LAST_FRAG
	binary.Write(buf, binary.LittleEndian, uint32(0x10000000)) // Data representation (little-endian)
	binary.Write(buf, binary.LittleEndian, uint16(0))          // Frag length (will update)
	binary.Write(buf, binary.LittleEndian, uint16(0))          // Auth length
	binary.Write(buf, binary.LittleEndian, uint32(1))          // Call ID

	// Bind body
	binary.Write(buf, binary.LittleEndian, uint16(5840))      // Max xmit frag
	binary.Write(buf, binary.LittleEndian, uint16(5840))      // Max recv frag
	binary.Write(buf, binary.LittleEndian, uint32(0))         // Assoc group
	binary.Write(buf, binary.LittleEndian, uint8(1))          // Num ctx items
	binary.Write(buf, binary.LittleEndian, [3]uint8{0, 0, 0}) // Padding

	// Context item
	binary.Write(buf, binary.LittleEndian, uint16(0))             // Context ID
	binary.Write(buf, binary.LittleEndian, uint8(1))              // Num trans items
	binary.Write(buf, binary.LittleEndian, uint8(0))              // Reserved
	buf.WriteString(srvsvcUUID)                                   // Interface UUID (16 bytes)
	binary.Write(buf, binary.LittleEndian, uint16(srvsvcVersion)) // Interface version
	binary.Write(buf, binary.LittleEndian, uint16(0))             // Interface version minor

	// Transfer syntax (NDR)
	ndrUUID := []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
	buf.Write(ndrUUID)
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000)) // Transfer syntax version

	// Update fragment length
	data := buf.Bytes()
	binary.LittleEndian.PutUint16(data[8:10], uint16(len(data)))

	return data
}

// netSessionEnumCall performs the actual NetSessEnum RPC call
func netSessionEnumCall(pipe *smb2.File, serverName string) ([]*SessionInfo10, error) {
	// Build NetSessionEnum request
	requestPDU := buildNetSessionEnumRequest(serverName)

	// Write request
	_, err := pipe.Write(requestPDU)
	if err != nil {
		return nil, fmt.Errorf("failed to write request: %w", err)
	}

	// Read response
	response := make([]byte, 65536) // Larger buffer for session data
	n, err := pipe.Read(response)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}

	// Parse response
	sessions, err := parseNetSessionEnumResponse(response[:n])
	if err != nil {
		return nil, fmt.Errorf("failed to parse response: %w", err)
	}

	return sessions, nil
}

// buildNetSessionEnumRequest constructs NetSessionEnum RPC request
func buildNetSessionEnumRequest(serverName string) []byte {
	buf := new(bytes.Buffer)

	// DCERPC header
	buf.WriteByte(5)                                                 // RPC version
	buf.WriteByte(0)                                                 // RPC version minor
	buf.WriteByte(dcerpcTypeRequest)                                 // Packet type: Request
	buf.WriteByte(0x03)                                              // Flags: PFC_FIRST_FRAG | PFC_LAST_FRAG
	binary.Write(buf, binary.LittleEndian, uint32(0x10000000))       // Data representation
	binary.Write(buf, binary.LittleEndian, uint16(0))                // Frag length (will update)
	binary.Write(buf, binary.LittleEndian, uint16(0))                // Auth length
	binary.Write(buf, binary.LittleEndian, uint32(2))                // Call ID
	binary.Write(buf, binary.LittleEndian, uint32(0))                // Alloc hint
	binary.Write(buf, binary.LittleEndian, uint16(0))                // Context ID
	binary.Write(buf, binary.LittleEndian, uint16(netSessEnumOpnum)) // Opnum: NetSessEnum

	// NetSessEnum parameters (simplified - level 10)
	// ServerName (nullable pointer)
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000)) // Referent ID
	encodeUnicodeString(buf, serverName)

	// ClientName (NULL)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// UserName (NULL)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Level (10 = SESSION_INFO_10)
	binary.Write(buf, binary.LittleEndian, uint32(10))

	// InfoStruct container
	binary.Write(buf, binary.LittleEndian, uint32(10))         // Level
	binary.Write(buf, binary.LittleEndian, uint32(0x00020004)) // Referent ID
	binary.Write(buf, binary.LittleEndian, uint32(0))          // Count
	binary.Write(buf, binary.LittleEndian, uint32(0))          // Null pointer

	// PrefMaxLen
	binary.Write(buf, binary.LittleEndian, uint32(0xFFFFFFFF))

	// ResumeHandle (NULL)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Update fragment length
	data := buf.Bytes()
	binary.LittleEndian.PutUint16(data[8:10], uint16(len(data)))

	return data
}

// encodeUnicodeString encodes a string as NDR Unicode (UTF-16LE with null terminator)
func encodeUnicodeString(buf *bytes.Buffer, s string) {
	// Convert to UTF-16LE
	utf16 := encodeUTF16LE(s)

	// Max count (with null terminator)
	binary.Write(buf, binary.LittleEndian, uint32(len(utf16)/2+1))
	// Offset
	binary.Write(buf, binary.LittleEndian, uint32(0))
	// Actual count
	binary.Write(buf, binary.LittleEndian, uint32(len(utf16)/2+1))
	// String data
	buf.Write(utf16)
	// Null terminator
	buf.WriteByte(0)
	buf.WriteByte(0)

	// Alignment to 4 bytes
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

// encodeUTF16LE converts a string to UTF-16LE
func encodeUTF16LE(s string) []byte {
	runes := []rune(s)
	buf := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(buf[i*2:], uint16(r))
	}
	return buf
}

// parseNetSessionEnumResponse parses NetSessionEnum RPC response
func parseNetSessionEnumResponse(data []byte) ([]*SessionInfo10, error) {
	if len(data) < 24 {
		return nil, fmt.Errorf("response too short")
	}

	// Skip DCERPC header (24 bytes)
	payload := data[24:]

	if len(payload) < 12 {
		return nil, fmt.Errorf("payload too short")
	}

	// Parse response structure using NDR unmarshaling
	reader := bytes.NewReader(payload)

	var level, containerPtr, entryCount uint32
	binary.Read(reader, binary.LittleEndian, &level)
	binary.Read(reader, binary.LittleEndian, &containerPtr)
	binary.Read(reader, binary.LittleEndian, &entryCount)

	if entryCount == 0 {
		return []*SessionInfo10{}, nil
	}

	// Skip array pointer (4 bytes)
	var arrayPtr uint32
	binary.Read(reader, binary.LittleEndian, &arrayPtr)

	sessions := make([]*SessionInfo10, 0, entryCount)

	// Parse SESSION_INFO_10 structures
	// Each structure contains pointers that need to be dereferenced
	type sessionPointers struct {
		ClientNamePtr uint32
		UserNamePtr   uint32
		Time          uint32
		IdleTime      uint32
	}

	// Read all structure headers first (pointers)
	sessionPtrs := make([]sessionPointers, entryCount)
	for i := uint32(0); i < entryCount; i++ {
		binary.Read(reader, binary.LittleEndian, &sessionPtrs[i].ClientNamePtr)
		binary.Read(reader, binary.LittleEndian, &sessionPtrs[i].UserNamePtr)
		binary.Read(reader, binary.LittleEndian, &sessionPtrs[i].Time)
		binary.Read(reader, binary.LittleEndian, &sessionPtrs[i].IdleTime)
	}

	// Now read the actual string data (dereferenced pointers)
	// This is a simplified parser - assumes strings follow structures
	for i := uint32(0); i < entryCount; i++ {
		session := &SessionInfo10{
			Time:     sessionPtrs[i].Time,
			IdleTime: sessionPtrs[i].IdleTime,
		}

		// Parse client name if pointer is not null
		if sessionPtrs[i].ClientNamePtr != 0 {
			clientName, err := parseNDRString(reader)
			if err == nil {
				session.ClientName = clientName
			}
		}

		// Parse user name if pointer is not null
		if sessionPtrs[i].UserNamePtr != 0 {
			userName, err := parseNDRString(reader)
			if err == nil {
				session.UserName = userName
			}
		}

		sessions = append(sessions, session)
	}

	return sessions, nil
}

// parseNDRString parses an NDR Unicode string (conformant varying string)
func parseNDRString(reader *bytes.Reader) (string, error) {
	// Max count (4 bytes)
	var maxCount uint32
	if err := binary.Read(reader, binary.LittleEndian, &maxCount); err != nil {
		return "", err
	}

	// Offset (4 bytes)
	var offset uint32
	if err := binary.Read(reader, binary.LittleEndian, &offset); err != nil {
		return "", err
	}

	// Actual count (4 bytes)
	var actualCount uint32
	if err := binary.Read(reader, binary.LittleEndian, &actualCount); err != nil {
		return "", err
	}

	if actualCount == 0 {
		return "", nil
	}

	// Read UTF-16LE string data
	strBytes := make([]byte, actualCount*2)
	if _, err := reader.Read(strBytes); err != nil {
		return "", err
	}

	// Convert UTF-16LE to UTF-8
	str := decodeUTF16LE(strBytes)

	// Align to 4-byte boundary
	currentPos := 12 + int(actualCount*2) // 12 = header size
	padding := (4 - (currentPos % 4)) % 4
	reader.Seek(int64(padding), 1) // Skip padding

	return str, nil
}

// decodeUTF16LE converts UTF-16LE bytes to UTF-8 string
func decodeUTF16LE(b []byte) string {
	if len(b)%2 != 0 {
		return ""
	}

	runes := make([]rune, 0, len(b)/2)
	for i := 0; i < len(b); i += 2 {
		r := binary.LittleEndian.Uint16(b[i : i+2])
		if r == 0 {
			break // Null terminator
		}
		runes = append(runes, rune(r))
	}

	return string(runes)
}
