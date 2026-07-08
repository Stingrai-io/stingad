package shadow

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TestSavePFXRoundTrip generates a self-signed cert, writes it via savePFX,
// then decodes the resulting file. Confirms the PFX is valid PKCS#12 that
// consumers like Rubeus and certipy would actually accept.
func TestSavePFXRoundTrip(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	dir := t.TempDir()
	pfxPath := filepath.Join(dir, "test.pfx")
	if err := savePFX(cert, key, pfxPath, "stingad"); err != nil {
		t.Fatalf("savePFX: %v", err)
	}

	// File must exist with 0600 perms.
	info, err := os.Stat(pfxPath)
	if err != nil {
		t.Fatalf("stat pfx: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("pfx perms = %o, want 0600", perm)
	}

	// Contents must parse back as PKCS#12.
	raw, err := os.ReadFile(pfxPath)
	if err != nil {
		t.Fatalf("read pfx: %v", err)
	}
	gotKey, gotCert, err := pkcs12.Decode(raw, "stingad")
	if err != nil {
		t.Fatalf("decode pfx: %v", err)
	}
	if gotCert.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("decoded cert serial mismatch")
	}
	if _, ok := gotKey.(*rsa.PrivateKey); !ok {
		t.Errorf("decoded key is not *rsa.PrivateKey, got %T", gotKey)
	}
}
