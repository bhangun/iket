package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bhangun/iket/pkg/config"
)

func TestEnsureDefaultScaffoldRestrictsConfigAndBackupPermissions(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config", "config.yaml")
	servicesPath := filepath.Join(dir, "config", "service.yaml")

	if err := os.MkdirAll(filepath.Dir(configPath), 0755); err != nil {
		t.Fatal(err)
	}
	original := []byte("security:\n  basicAuthUsers:\n    admin: old-secret\n")
	if err := os.WriteFile(configPath, original, 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := ensureDefaultScaffold(configPath, servicesPath, config.StorageConfig{Mode: "file"}, true); err != nil {
		t.Fatalf("ensureDefaultScaffold() error = %v", err)
	}

	configInfo, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("stat generated config: %v", err)
	}
	if got := configInfo.Mode().Perm(); got != 0600 {
		t.Errorf("generated config permissions = %04o, want 0600", got)
	}

	backupPaths, err := filepath.Glob(configPath + ".*.bak")
	if err != nil {
		t.Fatalf("find config backups: %v", err)
	}
	if len(backupPaths) != 1 {
		t.Fatalf("backup count = %d, want 1", len(backupPaths))
	}
	backupInfo, err := os.Stat(backupPaths[0])
	if err != nil {
		t.Fatalf("stat config backup: %v", err)
	}
	if got := backupInfo.Mode().Perm(); got != 0600 {
		t.Errorf("config backup permissions = %04o, want 0600", got)
	}
	backupContent, err := os.ReadFile(backupPaths[0])
	if err != nil {
		t.Fatalf("read config backup: %v", err)
	}
	if string(backupContent) != string(original) {
		t.Errorf("config backup content = %q, want original content %q", backupContent, original)
	}
}

func TestEnsureDefaultScaffoldDoesNotChangeUntouchedConfigPermissions(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.yaml")
	servicesPath := filepath.Join(dir, "service.yaml")
	original := []byte("custom: true\n")

	if err := os.WriteFile(configPath, original, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureDefaultScaffold(configPath, servicesPath, config.StorageConfig{Mode: "file"}, false); err != nil {
		t.Fatalf("ensureDefaultScaffold() error = %v", err)
	}

	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("stat untouched config: %v", err)
	}
	if got := info.Mode().Perm(); got != 0644 {
		t.Errorf("untouched config permissions = %04o, want 0644", got)
	}
	content, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatalf("read untouched config: %v", err)
	}
	if string(content) != string(original) {
		t.Errorf("untouched config content = %q, want %q", content, original)
	}
}
