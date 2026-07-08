package smb

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/hirochachacha/go-smb2"
)

// MS-RRP (Remote Registry) over the \winreg named pipe. Used to read a CA's
// EditFlags registry value, which is where EDITF_ATTRIBUTESUBJECTALTNAME2 (the
// ESC6 condition) actually lives — it is NOT in any LDAP attribute. Everything
// rides DCERPC over SMB (port 445), so it works through a single forwarded port
// with no dynamic RPC endpoint mapper.

// winreg interface 338cd001-2244-31f1-aaaa-900038001003 v1.0, wire-encoded
// (Data1-3 little-endian, Data4-5 big-endian).
var winregUUID = []byte{
	0x01, 0xd0, 0x8c, 0x33, 0x44, 0x22, 0xf1, 0x31,
	0xaa, 0xaa, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03,
}

const (
	regOpenLocalMachine = 2  // OpenLocalMachine
	regOpenKey          = 15 // BaseRegOpenKey
	regQueryValue       = 17 // BaseRegQueryValue

	keyRead = 0x00020019 // REGSAM KEY_READ

	// Default Enterprise CA policy module; EditFlags lives beneath it.
	defaultPolicyModule = "CertificateAuthority_MicrosoftDefault.Policy"
)

func winregDebug(label string, b []byte) {
	if os.Getenv("WINREG_DEBUG") != "" {
		fmt.Fprintf(os.Stderr, "[winreg] %s (%d): %x\n", label, len(b), b)
	}
}

// ReadCAEditFlags opens \\host over SMB, walks the registry to the CA's policy
// module, and returns the EditFlags DWORD. host should be reachable (e.g. the
// dc-ip); caName is the CA's common name (e.g. "corp-CA").
func ReadCAEditFlags(host, username, password, hash, domain, caName string) (uint32, error) {
	addr := fmt.Sprintf("%s:445", host)
	conn, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return 0, fmt.Errorf("connect %s: %w", addr, err)
	}
	defer conn.Close()

	d := &smb2.Dialer{Initiator: newNTLMInitiator(username, password, hash, domain)}
	session, err := d.Dial(conn)
	if err != nil {
		return 0, fmt.Errorf("SMB auth: %w", err)
	}
	defer session.Logoff()

	fs, err := session.Mount("IPC$")
	if err != nil {
		return 0, fmt.Errorf("mount IPC$: %w", err)
	}
	defer fs.Umount()

	pipe, err := fs.OpenFile("winreg", os.O_RDWR, 0)
	if err != nil {
		return 0, fmt.Errorf("open winreg pipe (Remote Registry service may be off): %w", err)
	}
	defer pipe.Close()

	if err := dcerpcBindTo(pipe, winregUUID, 1); err != nil {
		return 0, fmt.Errorf("winreg bind: %w", err)
	}

	// OpenLocalMachine -> HKLM handle
	hklm, err := regOpenLocalMachineCall(pipe)
	if err != nil {
		return 0, fmt.Errorf("OpenLocalMachine: %w", err)
	}

	// BaseRegOpenKey on the CA policy-module subkey
	subkey := fmt.Sprintf(`SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\%s\PolicyModules\%s`, caName, defaultPolicyModule)
	hKey, err := regOpenKeyCall(pipe, hklm, subkey)
	if err != nil {
		return 0, fmt.Errorf("open %q: %w", subkey, err)
	}

	// BaseRegQueryValue("EditFlags")
	flags, err := regQueryDWORD(pipe, hKey, "EditFlags")
	if err != nil {
		return 0, fmt.Errorf("query EditFlags: %w", err)
	}
	return flags, nil
}

// dcerpcBindTo binds the pipe to an arbitrary interface UUID/version.
func dcerpcBindTo(pipe *smb2.File, ifaceUUID []byte, verMajor uint16) error {
	buf := new(bytes.Buffer)
	buf.WriteByte(5)                                     // ver
	buf.WriteByte(0)                                     // minor
	buf.WriteByte(dcerpcTypeBind)                        // bind
	buf.WriteByte(0x03)                                  // first+last frag
	binary.Write(buf, binary.LittleEndian, uint32(0x10)) // data rep
	binary.Write(buf, binary.LittleEndian, uint16(0))    // frag len (patch)
	binary.Write(buf, binary.LittleEndian, uint16(0))    // auth len
	binary.Write(buf, binary.LittleEndian, uint32(1))    // call id
	binary.Write(buf, binary.LittleEndian, uint16(5840)) // max xmit
	binary.Write(buf, binary.LittleEndian, uint16(5840)) // max recv
	binary.Write(buf, binary.LittleEndian, uint32(0))    // assoc group
	binary.Write(buf, binary.LittleEndian, uint8(1))     // num ctx
	binary.Write(buf, binary.LittleEndian, [3]uint8{0, 0, 0})
	binary.Write(buf, binary.LittleEndian, uint16(0)) // ctx id
	binary.Write(buf, binary.LittleEndian, uint8(1))  // num trans
	binary.Write(buf, binary.LittleEndian, uint8(0))  // reserved
	buf.Write(ifaceUUID)
	binary.Write(buf, binary.LittleEndian, verMajor)
	binary.Write(buf, binary.LittleEndian, uint16(0))
	// NDR transfer syntax
	buf.Write([]byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60})
	binary.Write(buf, binary.LittleEndian, uint32(2)) // transfer syntax ver

	data := buf.Bytes()
	binary.LittleEndian.PutUint16(data[8:10], uint16(len(data)))
	if _, err := pipe.Write(data); err != nil {
		return err
	}
	resp := make([]byte, 4096)
	n, err := pipe.Read(resp)
	if err != nil {
		return err
	}
	if n < 16 || resp[2] != dcerpcTypeBindAck {
		return fmt.Errorf("no bind ack (got type %d)", resp[2])
	}
	return nil
}

// dcerpcCall frames a DCERPC request for opnum with the given stub, sends it,
// and returns the response stub (everything after the 24-byte response header).
func dcerpcCall(pipe *smb2.File, opnum uint16, stub []byte, callID uint32) ([]byte, error) {
	buf := new(bytes.Buffer)
	buf.WriteByte(5)
	buf.WriteByte(0)
	buf.WriteByte(dcerpcTypeRequest)
	buf.WriteByte(0x03)
	binary.Write(buf, binary.LittleEndian, uint32(0x10))      // data rep
	binary.Write(buf, binary.LittleEndian, uint16(0))         // frag len (patch)
	binary.Write(buf, binary.LittleEndian, uint16(0))         // auth len
	binary.Write(buf, binary.LittleEndian, callID)            // call id
	binary.Write(buf, binary.LittleEndian, uint32(len(stub))) // alloc hint
	binary.Write(buf, binary.LittleEndian, uint16(0))         // ctx id
	binary.Write(buf, binary.LittleEndian, opnum)             // opnum
	buf.Write(stub)

	data := buf.Bytes()
	binary.LittleEndian.PutUint16(data[8:10], uint16(len(data)))
	if _, err := pipe.Write(data); err != nil {
		return nil, err
	}
	resp := make([]byte, 8192)
	n, err := pipe.Read(resp)
	if err != nil {
		return nil, err
	}
	if n < 24 {
		return nil, fmt.Errorf("short response (%d bytes)", n)
	}
	// type 3 = fault: surface the NCA status (offset 24) instead of a vague short read
	if resp[2] == 0x03 {
		var status uint32
		if n >= 28 {
			status = binary.LittleEndian.Uint32(resp[24:28])
		}
		return nil, fmt.Errorf("DCERPC fault 0x%08x", status)
	}
	return resp[24:n], nil
}

// regOpenLocalMachineCall returns the 20-byte HKLM handle.
func regOpenLocalMachineCall(pipe *smb2.File) ([]byte, error) {
	stub := new(bytes.Buffer)
	binary.Write(stub, binary.LittleEndian, uint32(0))       // ServerName = NULL
	binary.Write(stub, binary.LittleEndian, uint32(keyRead)) // samDesired
	out, err := dcerpcCall(pipe, regOpenLocalMachine, stub.Bytes(), 2)
	if err != nil {
		return nil, err
	}
	winregDebug("OpenLocalMachine resp", out)
	if len(out) < 24 {
		return nil, fmt.Errorf("short (%d)", len(out))
	}
	ret := binary.LittleEndian.Uint32(out[20:24]) // handle(20) + return(4)
	if ret != 0 {
		return nil, fmt.Errorf("win32 error %d", ret)
	}
	return out[:20], nil
}

// regOpenKeyCall opens a subkey under an existing handle and returns the new handle.
func regOpenKeyCall(pipe *smb2.File, parent []byte, subkey string) ([]byte, error) {
	stub := new(bytes.Buffer)
	stub.Write(parent) // hKey (20)
	writeRRPUnicodeStringInline(stub, subkey)
	binary.Write(stub, binary.LittleEndian, uint32(0))       // dwOptions
	binary.Write(stub, binary.LittleEndian, uint32(keyRead)) // samDesired

	winregDebug("OpenKey req", stub.Bytes())
	out, err := dcerpcCall(pipe, regOpenKey, stub.Bytes(), 3)
	if err != nil {
		return nil, err
	}
	if len(out) < 24 {
		return nil, fmt.Errorf("short (%d)", len(out))
	}
	ret := binary.LittleEndian.Uint32(out[20:24])
	if ret != 0 {
		return nil, fmt.Errorf("win32 error %d", ret)
	}
	return out[:20], nil
}

// regQueryDWORD reads a REG_DWORD value by name from an open key handle.
func regQueryDWORD(pipe *smb2.File, hKey []byte, valueName string) (uint32, error) {
	const bufSize = 256
	stub := new(bytes.Buffer)
	stub.Write(hKey) // (20)
	writeRRPUnicodeStringInline(stub, valueName)
	// Each [in,out,unique] pointer: referent immediately followed by its value
	// (inline style, matching BaseRegOpenKey above).
	binary.Write(stub, binary.LittleEndian, uint32(0x00020004)) // lpType ref
	binary.Write(stub, binary.LittleEndian, uint32(0))          // *lpType = 0
	binary.Write(stub, binary.LittleEndian, uint32(0x00020008)) // lpData ref
	binary.Write(stub, binary.LittleEndian, uint32(bufSize))    // lpData max_count
	binary.Write(stub, binary.LittleEndian, uint32(0))          // offset
	binary.Write(stub, binary.LittleEndian, uint32(0))          // actual_count (0 on input)
	binary.Write(stub, binary.LittleEndian, uint32(0x0002000c)) // lpcbData ref
	binary.Write(stub, binary.LittleEndian, uint32(bufSize))    // *lpcbData = offered size
	binary.Write(stub, binary.LittleEndian, uint32(0x00020010)) // lpcbLen ref
	binary.Write(stub, binary.LittleEndian, uint32(0))          // *lpcbLen = 0

	winregDebug("QueryValue req", stub.Bytes())
	out, err := dcerpcCall(pipe, regQueryValue, stub.Bytes(), 4)
	if err != nil {
		return 0, err
	}
	return parseQueryDWORD(out)
}

// parseQueryDWORD pulls the REG_DWORD out of a BaseRegQueryValue response.
func parseQueryDWORD(out []byte) (uint32, error) {
	r := bytes.NewReader(out)
	var ref, typ uint32
	binary.Read(r, binary.LittleEndian, &ref) // lpType referent
	binary.Read(r, binary.LittleEndian, &typ) // *lpType (REG_DWORD = 4)
	// lpData: referent, max_count, offset, actual_count, then bytes
	var dataRef, maxCount, offset, actual uint32
	binary.Read(r, binary.LittleEndian, &dataRef)
	binary.Read(r, binary.LittleEndian, &maxCount)
	binary.Read(r, binary.LittleEndian, &offset)
	binary.Read(r, binary.LittleEndian, &actual)
	if actual < 4 {
		return 0, fmt.Errorf("value too small (%d bytes, type %d)", actual, typ)
	}
	val := make([]byte, 4)
	if _, err := r.Read(val); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(val), nil
}

// writeRRPUnicodeStringInline writes a full RRP_UNICODE_STRING with its Buffer
// array placed inline (referent immediately followed by the conformant-varying
// WCHAR array), matching the inline pointer style this codebase already uses for
// SRVSVC. Length/MaximumLength and the array include the null terminator.
func writeRRPUnicodeStringInline(buf *bytes.Buffer, s string) {
	chars := len([]rune(s)) + 1 // incl null
	n := chars * 2
	binary.Write(buf, binary.LittleEndian, uint16(n))          // Length
	binary.Write(buf, binary.LittleEndian, uint16(n))          // MaximumLength
	binary.Write(buf, binary.LittleEndian, uint32(0x00020000)) // Buffer referent
	binary.Write(buf, binary.LittleEndian, uint32(chars))      // max_count
	binary.Write(buf, binary.LittleEndian, uint32(0))          // offset
	binary.Write(buf, binary.LittleEndian, uint32(chars))      // actual_count
	buf.Write(encodeUTF16LE(s))
	buf.WriteByte(0)
	buf.WriteByte(0)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}
