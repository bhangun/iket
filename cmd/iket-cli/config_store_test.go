package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveCLIConfigAtomicallyRoundTripsAndRestrictsPermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := &CLIConfig{
		CurrentContext: "prod",
		Contexts: map[string]Context{
			"prod": {ServerURL: "https://gateway.example", CertFile: "/certs/client.crt", KeyFile: "/certs/client.key", CAFile: "/certs/ca.crt", Strict: true},
		},
	}
	if err := saveCLIConfig(cfg); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(home, ".iket", "cli-config.yaml")
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("config mode = %04o, want 0600", got)
	}
	dirInfo, err := os.Stat(filepath.Dir(configPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Fatalf("config directory mode = %04o, want 0700", got)
	}
	loaded, err := loadCLIConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.CurrentContext != "prod" || loaded.Contexts["prod"] != cfg.Contexts["prod"] {
		t.Fatalf("config round-trip mismatch: %+v", loaded)
	}
}

func TestSaveCLIConfigRejectsNilConfig(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	if err := saveCLIConfig(nil); err == nil {
		t.Fatal("expected nil config to be rejected")
	}
}

func TestLoadCLIConfigRejectsSymlinkedConfigFile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.Mkdir(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("current_context: prod\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(configDir, "cli-config.yaml")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := loadCLIConfig(); err == nil || !strings.Contains(err.Error(), "regular non-symlink") {
		t.Fatalf("expected symlink config rejection, got %v", err)
	}
}

func TestSaveCLIConfigRejectsSymlinkedConfigDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, ".iket")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
	if err := saveCLIConfig(cfg); err == nil {
		t.Fatal("expected symlinked config directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "cli-config.yaml")); !os.IsNotExist(err) {
		t.Fatalf("write escaped through symlinked directory, stat err=%v", err)
	}
}

func TestWriteCLIConfigAtomicallyPreservesExistingFileOnValidationFailure(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "cli-config.yaml")
	if err := os.WriteFile(configPath, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(configPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(configPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writeCLIConfigAtomically(configPath, []byte("replacement")); err == nil {
		t.Fatal("expected non-regular destination to be rejected")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "cli-config.yaml" {
		t.Fatalf("unexpected temporary artifacts after failed write: %v", entries)
	}
}

func TestLoadCLIConfigReportsUnreadableOrInvalidPathErrors(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.WriteFile(filepath.Join(home, ".iket"), []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCLIConfig(); err == nil {
		t.Fatal("expected invalid config directory path to be reported")
	}
}
