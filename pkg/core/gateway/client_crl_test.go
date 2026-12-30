package gateway

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
)

func writeTestCAAndCRL(t *testing.T, revokedSerial *big.Int, nextUpdate time.Time) (string, string, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil { t.Fatal(err) }
	now := time.Now().UTC()
	thisUpdate := now.Add(-time.Minute)
	if !nextUpdate.After(thisUpdate) {
		// Keep the generated CRL structurally valid while making it expired.
		thisUpdate = nextUpdate.Add(-time.Minute)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "Iket test CA"},
		NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24*time.Hour),
		IsCA: true,
		BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &key.PublicKey, key)
	if err != nil { t.Fatal(err) }
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil { t.Fatal(err) }

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0600); err != nil { t.Fatal(err) }
	entries := []x509.RevocationListEntry{}
	if revokedSerial != nil {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: revokedSerial, RevocationTime: now.Add(-time.Minute)})
	}
	thisUpdate := now.Add(-time.Minute)
	if !nextUpdate.After(thisUpdate) {
		thisUpdate = nextUpdate.Add(-time.Hour)
	}
	crlTemplate := &x509.RevocationList{
		Number: big.NewInt(1),
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
		RevokedCertificateEntries: entries,
	}
	crlDER, err := x509.CreateRevocationList(rand.Reader, crlTemplate, caCert, key)
	if err != nil { t.Fatal(err) }
	crlPath := filepath.Join(dir, "client.crl")
	if err := os.WriteFile(crlPath, pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER}), 0600); err != nil { t.Fatal(err) }
	return caPath, crlPath, caCert
}

func TestLoadClientRevocationListRejectsRevokedSerial(t *testing.T) {
	serial := big.NewInt(42)
	caPath, crlPath, _ := writeTestCAAndCRL(t, serial, time.Now().Add(time.Hour))
	revoked, err := loadClientRevocationList(crlPath, caPath)
	if err != nil { t.Fatal(err) }
	if _, ok := revoked[serial.Text(16)]; !ok { t.Fatalf("serial %s missing from CRL", serial) }
}

func TestLoadClientRevocationListRejectsExpiredCRL(t *testing.T) {
	// Keep NextUpdate after ThisUpdate while ensuring it is already expired.
	caPath, crlPath, _ := writeTestCAAndCRL(t, nil, time.Now().Add(-30*time.Second))
	if _, err := loadClientRevocationList(crlPath, caPath); err == nil {
		t.Fatal("expected expired CRL to be rejected")
	}
}

func TestLoadClientRevocationListRequiresCA(t *testing.T) {
	if _, err := loadClientRevocationList("client.crl", ""); err == nil {
		t.Fatal("expected missing CA path to be rejected")
	}
}

func TestBuildServerTLSConfigEnforcesRevocation(t *testing.T) {
	serial := big.NewInt(1234)
	caPath, crlPath, caCert := writeTestCAAndCRL(t, serial, time.Now().Add(time.Hour))
	tlsConfig, err := buildServerTLSConfig(config.TLSConfig{
		ClientCAFile: caPath,
		ClientCRLFile: crlPath,
		ClientAuthType: "RequireAndVerifyClientCert",
	})
	if err != nil { t.Fatal(err) }
	if tlsConfig.VerifyConnection == nil { t.Fatal("expected CRL verification callback") }
	leaf := &x509.Certificate{SerialNumber: serial}
	revokedState := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf, caCert}}}
	if err := tlsConfig.VerifyConnection(revokedState); err == nil {
		t.Fatal("expected revoked client certificate to be rejected")
	}
	leaf.SerialNumber = big.NewInt(5678)
	if err := tlsConfig.VerifyConnection(revokedState); err != nil {
		t.Fatalf("expected non-revoked client certificate to pass: %v", err)
	}
}

func TestBuildServerTLSConfigRequiresVerifiedClientAuthForCRL(t *testing.T) {
	caPath, crlPath, _ := writeTestCAAndCRL(t, nil, time.Now().Add(time.Hour))
	_, err := buildServerTLSConfig(config.TLSConfig{
		ClientCAFile: caPath,
		ClientCRLFile: crlPath,
		ClientAuthType: "RequireAnyClientCert",
	})
	if err == nil { t.Fatal("expected unverified client-auth mode to be rejected with CRL enforcement") }
}
