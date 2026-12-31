package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readTestPEM(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestStageManagedContextCertsPublishesImmutableGenerations(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))

	first, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatalf("stage first generation: %v", err)
	}
	second, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatalf("stage second generation: %v", err)
	}
	if filepath.Dir(first.CertFile) == filepath.Dir(second.CertFile) {
		t.Fatal("expected each generation to have a distinct immutable directory")
	}
	for _, path := range []string{first.CAFile, first.CertFile, first.KeyFile, second.CAFile, second.CertFile, second.KeyFile} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected retained generation file %s: %v", path, err)
		}
	}
	keyInfo, err := os.Stat(second.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := keyInfo.Mode().Perm(); got != 0600 {
		t.Fatalf("expected private key mode 0600, got %04o", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(second.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("expected generation directory mode 0700, got %04o", got)
	}
}

func TestStageManagedContextCertsRejectsInvalidBundleWithoutPublishing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	_, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), "not a private key")
	if err == nil {
		t.Fatal("expected invalid private key to be rejected")
	}
	baseDir := filepath.Join(home, ".iket", "certs", "contexts", "prod")
	entries, readErr := os.ReadDir(baseDir)
	if readErr != nil {
		t.Fatalf("read generation directory: %v", readErr)
	}
	if len(entries) != 0 {
		t.Fatalf("invalid generation must not be published; found %d entries", len(entries))
	}
	_ = key
}
