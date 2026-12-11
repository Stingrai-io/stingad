package ldap

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/stingrai-io/stingad/internal/auth"
	"github.com/stingrai-io/stingad/pkg/models"
)

const testPassword = "Placeholder-Pw1-do-not-leak"

// fakeDC is a local LDAP listener that records every byte a client sends and
// answers each bind request with a fixed result code and message.
type fakeDC struct {
	ln         net.Listener
	resultCode int64
	message    string

	mu          sync.Mutex
	received    bytes.Buffer
	connections int
	simpleBinds int
}

func startFakeDC(t *testing.T, useTLS bool, resultCode int64, message string) *fakeDC {
	t.Helper()
	var ln net.Listener
	var err error
	if useTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}})
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	dc := &fakeDC{ln: ln, resultCode: resultCode, message: message}
	go dc.serve()
	t.Cleanup(func() { ln.Close() })
	return dc
}

func (dc *fakeDC) port() int { return dc.ln.Addr().(*net.TCPAddr).Port }

func (dc *fakeDC) serve() {
	for {
		c, err := dc.ln.Accept()
		if err != nil {
			return
		}
		dc.mu.Lock()
		dc.connections++
		dc.mu.Unlock()
		go dc.handle(c)
	}
}

type recorder struct{ dc *fakeDC }

func (r recorder) Write(p []byte) (int, error) {
	r.dc.mu.Lock()
	defer r.dc.mu.Unlock()
	return r.dc.received.Write(p)
}

func (dc *fakeDC) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	in := io.TeeReader(c, recorder{dc})
	for {
		p, err := ber.ReadPacket(in)
		if err != nil || len(p.Children) < 2 {
			return
		}
		op := p.Children[1]
		if op.ClassType != ber.ClassApplication || op.Tag != ldap.ApplicationBindRequest {
			return
		}
		if len(op.Children) > 2 && op.Children[2].Tag == 0 {
			dc.mu.Lock()
			dc.simpleBinds++
			dc.mu.Unlock()
		}
		resp := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, p.Children[0].Value, ""))
		br := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "")
		br.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, dc.resultCode, ""))
		br.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		br.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dc.message, ""))
		resp.AppendChild(br)
		if _, err := c.Write(resp.Bytes()); err != nil {
			return
		}
	}
}

// snapshot returns what the fake DC has seen so far.
func (dc *fakeDC) snapshot() (received []byte, connections, simpleBinds int) {
	dc.mu.Lock()
	defer dc.mu.Unlock()
	return append([]byte(nil), dc.received.Bytes()...), dc.connections, dc.simpleBinds
}

// assertNoPassword fails if the password reached the DC in any encoding.
func (dc *fakeDC) assertNoPassword(t *testing.T) {
	t.Helper()
	received, _, simpleBinds := dc.snapshot()
	if simpleBinds != 0 {
		t.Errorf("probe sent %d simple bind(s); simple binds carry the password", simpleBinds)
	}
	utf16 := make([]byte, 0, 2*len(testPassword))
	for _, r := range testPassword {
		utf16 = append(utf16, byte(r), 0)
	}
	if bytes.Contains(received, []byte(testPassword)) || bytes.Contains(received, utf16) {
		t.Errorf("the password reached the DC")
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "attacker.invalid"},
		DNSNames:     []string{"attacker.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// newContext builds the auth context the CLI would build from its flags.
func newContext(t *testing.T, tlsMode string, verifyCert bool) *auth.Context {
	t.Helper()
	if err := auth.Initialize(&models.Config{
		Domain:           "corp.local",
		DomainController: "127.0.0.1",
		Username:         "alice",
		Password:         testPassword,
		TLSMode:          tlsMode,
		TLSInsecure:      !verifyCert,
	}); err != nil {
		t.Fatal(err)
	}
	return auth.GetContext()
}

func usePorts(t *testing.T, plain, tlsPort int) {
	t.Helper()
	oldPlain, oldTLS := ldapPort, ldapsPort
	ldapPort, ldapsPort = plain, tlsPort
	t.Cleanup(func() { ldapPort, ldapsPort = oldPlain, oldTLS })
}

func TestSigningProbeNeverSendsThePassword(t *testing.T) {
	dc := startFakeDC(t, false, ldap.LDAPResultStrongAuthRequired, "00002028: integrity checking required")
	usePorts(t, dc.port(), 1)
	ctx := newContext(t, "auto", false)

	if got := testLDAPSigning("127.0.0.1", ctx); got != probeRequired {
		t.Errorf("signing = %q, want %q", got, probeRequired)
	}
	if _, connections, _ := dc.snapshot(); connections == 0 {
		t.Fatal("probe never reached the fake DC")
	}
	dc.assertNoPassword(t)
}

func TestSigningProbeSkippedWhenOperatorAsksForTLSOnly(t *testing.T) {
	for _, mode := range []string{"ldaps", "starttls"} {
		t.Run(mode, func(t *testing.T) {
			dc := startFakeDC(t, false, ldap.LDAPResultSuccess, "")
			usePorts(t, dc.port(), 1)
			ctx := newContext(t, mode, false)

			if got := testLDAPSigning("127.0.0.1", ctx); got != probeSkipped {
				t.Errorf("signing = %q, want %q", got, probeSkipped)
			}
			if _, connections, _ := dc.snapshot(); connections != 0 {
				t.Errorf("probe opened %d plain LDAP connection(s) despite --%s", connections, mode)
			}
		})
	}
}

func TestChannelBindingProbeHonoursVerifyCert(t *testing.T) {
	dc := startFakeDC(t, true, ldap.LDAPResultInvalidCredentials, "80090346: LdapErr: DSID-0C09058A")
	usePorts(t, 1, dc.port())
	ctx := newContext(t, "ldaps", true)

	if got := testChannelBinding("127.0.0.1", ctx); got != probeUnknown {
		t.Errorf("channel binding = %q, want %q for an unverifiable certificate", got, probeUnknown)
	}
	if received, _, _ := dc.snapshot(); len(received) != 0 {
		t.Errorf("probe sent %d byte(s) of LDAP to a DC whose certificate failed verification", len(received))
	}
}

func TestChannelBindingProbeWithoutVerifyCert(t *testing.T) {
	dc := startFakeDC(t, true, ldap.LDAPResultInvalidCredentials, "80090346: LdapErr: DSID-0C09058A")
	usePorts(t, 1, dc.port())
	ctx := newContext(t, "auto", false)

	if got := testChannelBinding("127.0.0.1", ctx); got != probeRequired {
		t.Errorf("channel binding = %q, want %q", got, probeRequired)
	}
	dc.assertNoPassword(t)
}

func TestCheckLDAPSecurityDoesNotCallAFailedProbeVulnerable(t *testing.T) {
	dc := startFakeDC(t, false, ldap.LDAPResultInvalidCredentials, "bad password")
	usePorts(t, dc.port(), 1)
	ctx := newContext(t, "auto", false)

	status := checkLDAPSecurity("127.0.0.1", ctx)
	if status.Signing != probeUnknown || status.Vulnerable {
		t.Errorf("signing = %q, vulnerable = %v; a refused login proves nothing about signing", status.Signing, status.Vulnerable)
	}
}

func TestClassifyResults(t *testing.T) {
	strong := ldap.NewError(ldap.LDAPResultStrongAuthRequired, errors.New("integrity checking required"))
	cbt := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("80090346: LdapErr: DSID-0C09058A"))
	other := ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("52e: bad password"))

	cases := []struct {
		name     string
		classify func(error) string
		err      error
		want     string
	}{
		{"signing ok", classifySigningResult, nil, probeNotRequired},
		{"signing strong auth", classifySigningResult, strong, probeRequired},
		{"signing other", classifySigningResult, other, probeUnknown},
		{"signing no credential", classifySigningResult, errNoNTLMCredential, probeSkipped},
		{"cbt ok", classifyChannelBindingResult, nil, probeNotRequired},
		{"cbt refused", classifyChannelBindingResult, cbt, probeRequired},
		{"cbt other", classifyChannelBindingResult, other, probeUnknown},
		{"cbt no credential", classifyChannelBindingResult, errNoNTLMCredential, probeSkipped},
	}
	for _, tc := range cases {
		if got := tc.classify(tc.err); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}
