package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateServerScaffoldRejectsUnsupportedMode(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "deployment")
	err := generateServerScaffold(outputDir, "unsupported", "", serverScaffoldOptions{}, false, false)
	if err == nil {
		t.Fatal("expected unsupported mode to be rejected")
	}
	if _, statErr := os.Stat(outputDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected output directory not to be created, stat error: %v", statErr)
	}
}

func TestGenerateServerScaffoldCreatesHostDeployment(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "deployment")
	options := serverScaffoldOptions{
		adminPassword: "test-admin-password-that-is-long-enough",
		httpPort:      "7100",
		httpsPort:     "8443",
		enrollmentPort: "9443",
		timezone:      "UTC",
	}
	if err := generateServerScaffold(outputDir, "host", "", options, true, false); err != nil {
		t.Fatalf("generate host scaffold: %v", err)
	}

	for _, path := range []string{
		filepath.Join(outputDir, "config", "config.yaml"),
		filepath.Join(outputDir, "config", "service.yaml"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("expected generated file %q: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(outputDir, "iket.service")); !os.IsNotExist(err) {
		t.Fatalf("did not expect systemd unit when disabled, stat error: %v", err)
	}
}
