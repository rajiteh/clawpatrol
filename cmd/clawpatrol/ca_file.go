package main

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/denoland/clawpatrol/internal/config"
)

// loadGatewayCA returns the MITM CA from gateway.ca_cert_file and
// gateway.ca_key_file when they are set, otherwise the CA stored in
// (or minted into) the database.
func loadGatewayCA(db *sql.DB, cfg *config.Gateway) (*CertCache, error) {
	certFile, keyFile := cfg.CAFiles()
	if certFile == "" {
		return loadOrMintCA(db)
	}
	cc, err := loadCAFromFiles(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	log.Printf("ca: loaded from %s (SHA-256 %s)", certFile, caFingerprintFromCert(cc.caCert))
	var stored []byte
	if db != nil && db.QueryRow(`SELECT cert_pem FROM ca_material WHERE id = 1`).Scan(&stored) == nil {
		if fp, err := caFingerprintFromPEM(stored); err == nil && fp != caFingerprintFromCert(cc.caCert) {
			log.Printf("ca: ignoring the different CA stored in the database (SHA-256 %s); clients that joined with it must join again", fp)
		}
	}
	return cc, nil
}

// logCAFilesReload notes that a CA file change waits for a restart.
func logCAFilesReload(prev, next *config.Gateway) {
	if prev == nil {
		return
	}
	pc, pk := prev.CAFiles()
	nc, nk := next.CAFiles()
	if pc != nc || pk != nk {
		log.Printf("config reload: ca_cert_file/ca_key_file changed; takes effect on restart")
	}
}

// loadCAFromFiles reads an operator-supplied MITM CA. The cert file
// must hold exactly one CA certificate: clients fetch it from /ca.crt
// and accept only one. The key must match the certificate.
func loadCAFromFiles(certFile, keyFile string) (*CertCache, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return nil, fmt.Errorf("ca_cert_file: %w", err)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, fmt.Errorf("ca_key_file: %w", err)
	}
	caPEM, err := canonicalMITMCAPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("ca_cert_file %s: %w", certFile, err)
	}
	cc, err := parseCertCache(caPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("ca_key_file %s: %w", keyFile, err)
	}
	pub, ok := cc.caKey.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cc.caCert.PublicKey) {
		return nil, fmt.Errorf("ca_key_file %s does not match the certificate in %s", keyFile, certFile)
	}
	if now := time.Now(); now.Before(cc.caCert.NotBefore) || now.After(cc.caCert.NotAfter) {
		return nil, fmt.Errorf("ca_cert_file %s is valid only from %s to %s",
			certFile, cc.caCert.NotBefore.UTC().Format(time.RFC3339), cc.caCert.NotAfter.UTC().Format(time.RFC3339))
	}
	return cc, nil
}

// firstPrivateKeyBlock returns the first PEM block whose type ends in
// "PRIVATE KEY". It skips the "EC PARAMETERS" block that
// `openssl ecparam -genkey` writes before the key.
func firstPrivateKeyBlock(keyPEM []byte) *pem.Block {
	rest := bytes.TrimSpace(keyPEM)
	for {
		blk, r := pem.Decode(rest)
		if blk == nil {
			return nil
		}
		if strings.HasSuffix(blk.Type, "PRIVATE KEY") {
			return blk
		}
		rest = r
	}
}

// parseCAPrivateKey decodes a SEC1 ("EC PRIVATE KEY"), PKCS#1
// ("RSA PRIVATE KEY") or PKCS#8 ("PRIVATE KEY") signing key.
func parseCAPrivateKey(blk *pem.Block) (crypto.Signer, error) {
	switch blk.Type {
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(blk.Bytes)
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(blk.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("unsupported PKCS#8 key type %T", k)
		}
		return s, nil
	}
	return nil, errors.New("unsupported key PEM type " + blk.Type + " (want EC, RSA or PKCS#8, unencrypted)")
}
