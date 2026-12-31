package api

import (
	"crypto/rand"
	"crypto/rsa"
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

func writeEnrollmentCAFixture(t *testing.T, dir string, certKey, storedKey *rsa.PrivateKey) string {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Iket test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "ca.key")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(storedKey)})
	if err := os.WriteFile(keyPath, keyPEM, 0644); err != nil {
		t.Fatal(err)
	}
	return certPath
}

func TestLoadEnrollmentCAProtectsAndValidatesPrivateKey(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeEnrollmentCAFixture(t, dir, key, key)

	loadedKey, _, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: certPath})
	if err != nil {
		t.Fatal(err)
	}
	if loadedKey.N.Cmp(key.N) != 0 {
		t.Fatal("loaded CA private key does not match fixture")
	}
	info, err := os.Stat(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("CA private key permissions = %04o, want 0600", got)
	}
}

func TestLoadEnrollmentCARejectsMismatchedPrivateKey(t *testing.T) {
	dir := t.TempDir()
	certKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeEnrollmentCAFixture(t, dir, certKey, otherKey)
	if _, _, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: certPath}); err == nil {
		t.Fatal("expected mismatched CA private key to be rejected")
	}
}

func TestLoadEnrollmentCARejectsSymlinkPrivateKey(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeEnrollmentCAFixture(t, dir, key, key)
	keyPath := filepath.Join(dir, "ca.key")
	outside := filepath.Join(t.TempDir(), "outside.key")
	if err := os.Rename(keyPath, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, keyPath); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, _, _, err := loadEnrollmentCA(config.TLSConfig{ClientCAFile: certPath}); err == nil {
		t.Fatal("expected symlink CA private key to be rejected")
	}
}


func TestLoadEnrollmentCASelectsExplicitIssuerFromTrustBundle(t *testing.T) {
	oldDir, newDir := t.TempDir(), t.TempDir()
	oldKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	oldCertPath := writeEnrollmentCAFixture(t, oldDir, oldKey, oldKey)
	newCertPath := writeEnrollmentCAFixture(t, newDir, newKey, newKey)

	oldPEM, err := os.ReadFile(oldCertPath)
	if err != nil {
		t.Fatal(err)
	}
	newPEM, err := os.ReadFile(newCertPath)
	if err != nil {
		t.Fatal(err)
	}
	trustBundlePath := filepath.Join(t.TempDir(), "client-ca-bundle.pem")
	if err := os.WriteFile(trustBundlePath, append(oldPEM, newPEM...), 0600); err != nil {
		t.Fatal(err)
	}

	loadedKey, issuer, returnedTrust, err := loadEnrollmentCA(config.TLSConfig{
		ClientCAFile:         trustBundlePath,
		EnrollmentCAFile:     newCertPath,
		EnrollmentCAKeyFile: filepath.Join(newDir, "ca.key"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if loadedKey.N.Cmp(newKey.N) != 0 {
		t.Fatal("selected issuer private key is not the explicitly configured CA key")
	}
	if issuer.Subject.CommonName != "Iket test CA" {
		t.Fatalf("unexpected issuer subject: %s", issuer.Subject)
	}
	if string(returnedTrust) != string(append(oldPEM, newPEM...)) {
		t.Fatal("enrollment response trust bundle does not preserve both trusted CAs")
	}
	info, err := os.Stat(filepath.Join(newDir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("explicit enrollment CA key permissions = %04o, want 0600", got)
	}
}

func TestLoadEnrollmentCARejectsIssuerOutsideTrustBundle(t *testing.T) {
	trustDir, issuerDir := t.TempDir(), t.TempDir()
	trustKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	trustCertPath := writeEnrollmentCAFixture(t, trustDir, trustKey, trustKey)
	issuerCertPath := writeEnrollmentCAFixture(t, issuerDir, issuerKey, issuerKey)
	if _, _, _, err := loadEnrollmentCA(config.TLSConfig{
		ClientCAFile:        trustCertPath,
		EnrollmentCAFile:    issuerCertPath,
		EnrollmentCAKeyFile: filepath.Join(issuerDir, "ca.key"),
	}); err == nil {
		t.Fatal("expected an issuer absent from the trust bundle to be rejected")
	}
}

func TestLoadEnrollmentCARequiresExplicitCertificateAndKeyTogether(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certPath := writeEnrollmentCAFixture(t, dir, key, key)
	if _, _, _, err := loadEnrollmentCA(config.TLSConfig{
		ClientCAFile:     certPath,
		EnrollmentCAFile: certPath,
	}); err == nil {
		t.Fatal("expected incomplete explicit issuer configuration to be rejected")
	}
}
