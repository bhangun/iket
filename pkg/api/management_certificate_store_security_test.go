package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func withManagedCertificateTestDir(t *testing.T) {
	t.Helper()
	original, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(original); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
}

func testCertificatePEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "managed-test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestSaveManagedCertificateProtectsPrivateKey(t *testing.T) {
	withManagedCertificateTestDir(t)

	keyPEM := "PRIVATE KEY MATERIAL"
	meta, err := saveManagedCertificate("test", "server", testCertificatePEM(t), keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := meta["key_pem"]; exists {
		t.Fatal("save result exposes private key material")
	}

	id, ok := meta["id"].(string)
	if !ok || id == "" {
		t.Fatalf("invalid certificate ID: %#v", meta["id"])
	}
	dir := certificatesDir()
	for path, want := range map[string]os.FileMode{
		dir: filepathMode(0700),
		filepath.Join(dir, id+".json"): filepathMode(0600),
		filepath.Join(dir, id+".key"):  filepathMode(0600),
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", path, got, want)
		}
	}
	stored, err := os.ReadFile(filepath.Join(dir, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(stored) == "" || containsJSONKey(t, stored, "key_pem") {
		t.Fatal("certificate metadata file contains private key material")
	}
	storedKey, err := os.ReadFile(filepath.Join(dir, id+".key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(storedKey) != keyPEM {
		t.Fatal("private key file content changed")
	}

	listed, err := loadManagedCertificates()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range listed {
		if _, exists := item["key_pem"]; exists {
			t.Fatal("certificate inventory exposes private key material")
		}
	}
}

func TestLoadManagedCertificatesSecuresLegacyPrivateKeyRecords(t *testing.T) {
	withManagedCertificateTestDir(t)
	dir := certificatesDir()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"id":"legacy","name":"legacy","cert_pem":"PUBLIC","key_pem":"PRIVATE"}`)
	path := filepath.Join(dir, "legacy.json")
	if err := os.WriteFile(path, legacy, 0644); err != nil {
		t.Fatal(err)
	}

	listed, err := loadManagedCertificates()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed %d certificates, want 1", len(listed))
	}
	if _, exists := listed[0]["key_pem"]; exists {
		t.Fatal("legacy private key was returned by certificate inventory")
	}
	for target, want := range map[string]os.FileMode{
		dir: 0700,
		path: 0600,
	} {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", target, got, want)
		}
	}
}

func TestDeleteManagedCertificateRemovesPrivateKey(t *testing.T) {
	withManagedCertificateTestDir(t)
	meta, err := saveManagedCertificate("test", "server", testCertificatePEM(t), "PRIVATE")
	if err != nil {
		t.Fatal(err)
	}
	id := meta["id"].(string)
	if err := deleteManagedCertificate(id); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		filepath.Join(certificatesDir(), id+".json"),
		filepath.Join(certificatesDir(), id+".key"),
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("expected %s to be removed, stat error = %v", path, err)
		}
	}
}

func containsJSONKey(t *testing.T, data []byte, key string) bool {
	t.Helper()
	var value map[string]interface{}
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	_, exists := value[key]
	return exists
}

func filepathMode(mode os.FileMode) os.FileMode { return mode }
