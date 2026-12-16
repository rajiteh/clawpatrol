package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

type testCA struct {
	certPEM []byte
	key     crypto.Signer
}

func newTestCA(t *testing.T, key crypto.Signer, isCA bool, notAfter time.Time) testCA {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "external test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return testCA{certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key: key}
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func rsaKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pkcs8PEM(t *testing.T, k crypto.Signer) []byte {
	t.Helper()
	b, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}

func sec1PEM(t *testing.T, k *ecdsa.PrivateKey) []byte {
	t.Helper()
	b, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
}

func writeCAFiles(t *testing.T, certPEM, keyPEM []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	c, k := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(c, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(k, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return c, k
}

// assertMintsTrustedLeaf checks that a leaf minted by cc verifies
// against the CA PEM a client would fetch from /ca.crt.
func assertMintsTrustedLeaf(t *testing.T, cc *CertCache) {
	t.Helper()
	leaf, err := cc.mint("api.example.test")
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cc.CertPEM()) {
		t.Fatal("CertPEM() holds no certificate")
	}
	lc, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lc.Verify(x509.VerifyOptions{Roots: pool, DNSName: "api.example.test"}); err != nil {
		t.Fatalf("leaf does not verify against the CA: %v", err)
	}
}

func TestLoadCAFromFilesKeyFormats(t *testing.T) {
	ec := ecKey(t)
	rk := rsaKey(t)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecParams := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}})
	cases := []struct {
		name   string
		key    crypto.Signer
		keyPEM []byte
	}{
		{"ec sec1", ec, sec1PEM(t, ec)},
		{"ec sec1 after EC PARAMETERS", ec, append(ecParams, sec1PEM(t, ec)...)},
		{"ec pkcs8", ec, pkcs8PEM(t, ec)},
		{"rsa pkcs1", rk, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})},
		{"rsa pkcs8", rk, pkcs8PEM(t, rk)},
		{"ed25519 pkcs8", ed, pkcs8PEM(t, ed)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ca := newTestCA(t, tc.key, true, time.Now().Add(24*time.Hour))
			c, k := writeCAFiles(t, ca.certPEM, tc.keyPEM)
			cc, err := loadCAFromFiles(c, k)
			if err != nil {
				t.Fatalf("loadCAFromFiles: %v", err)
			}
			if string(cc.CertPEM()) != string(ca.certPEM) {
				t.Fatalf("CertPEM() differs from the cert file")
			}
			assertMintsTrustedLeaf(t, cc)
		})
	}
}

func TestLoadCAFromFilesRejects(t *testing.T) {
	ec := ecKey(t)
	good := newTestCA(t, ec, true, time.Now().Add(24*time.Hour))
	other := newTestCA(t, ecKey(t), true, time.Now().Add(24*time.Hour))
	cases := []struct {
		name, want string
		certPEM    []byte
		keyPEM     []byte
	}{
		{"key mismatch", "does not match", good.certPEM, sec1PEM(t, ecKey(t))},
		{"two certificates", "exactly one certificate", append(append([]byte{}, good.certPEM...), other.certPEM...), sec1PEM(t, ec)},
		{"not a CA", "no usable MITM CA", newTestCA(t, ec, false, time.Now().Add(24*time.Hour)).certPEM, sec1PEM(t, ec)},
		{"expired", "is valid only from", newTestCA(t, ec, true, time.Now().Add(-time.Minute)).certPEM, sec1PEM(t, ec)},
		{"encrypted key", "unsupported key PEM type", good.certPEM, pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}})},
		{"no key", "bad pem", good.certPEM, []byte("not a key")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, k := writeCAFiles(t, tc.certPEM, tc.keyPEM)
			_, err := loadCAFromFiles(c, k)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if _, err := loadCAFromFiles(filepath.Join(t.TempDir(), "missing.crt"), "x"); err == nil || !strings.Contains(err.Error(), "ca_cert_file") {
		t.Fatalf("missing cert file: err = %v", err)
	}
}

func TestMintCapsLeafAtCAExpiry(t *testing.T) {
	ec := ecKey(t)
	caExpiry := time.Now().Add(2 * time.Hour).Truncate(time.Second)
	ca := newTestCA(t, ec, true, caExpiry)
	c, k := writeCAFiles(t, ca.certPEM, sec1PEM(t, ec))
	cc, err := loadCAFromFiles(c, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := cc.mint("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	lc, _ := x509.ParseCertificate(leaf.Certificate[0])
	if !lc.NotAfter.Equal(caExpiry) {
		t.Fatalf("leaf NotAfter = %s, want CA NotAfter %s", lc.NotAfter, caExpiry)
	}
}

func TestLoadGatewayCAPrefersFiles(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "clawpatrol.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	stored, err := loadOrMintCA(db)
	if err != nil {
		t.Fatal(err)
	}

	ec := ecKey(t)
	ca := newTestCA(t, ec, true, time.Now().Add(24*time.Hour))
	c, k := writeCAFiles(t, ca.certPEM, sec1PEM(t, ec))
	cfg := &config.Gateway{Settings: &config.GatewaySettings{CACertFile: c, CAKeyFile: k}}
	cc, err := loadGatewayCA(db, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(cc.CertPEM()) != string(ca.certPEM) {
		t.Fatal("file CA not used")
	}

	// The stored row stays as it was, so removing the file settings
	// returns to the database CA.
	again, err := loadGatewayCA(db, &config.Gateway{Settings: &config.GatewaySettings{}})
	if err != nil {
		t.Fatal(err)
	}
	if string(again.CertPEM()) != string(stored.CertPEM()) {
		t.Fatal("database CA changed")
	}
}
