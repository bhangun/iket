package api

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv(managementBackgroundWorkersDisabledEnv) == "" {
		if err := os.Setenv(managementBackgroundWorkersDisabledEnv, "true"); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "failed to disable API test background workers: %v\n", err)
			os.Exit(1)
		}
	}
	if os.Getenv(adminDataDirEnv) != "" {
		os.Exit(m.Run())
	}

	dir := fmt.Sprintf(".iket-test-admin-%d", os.Getpid())
	_ = os.RemoveAll(dir)
	if err := os.Setenv(adminDataDirEnv, dir); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "failed to set API test admin data dir: %v\n", err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestAdminDataDirUsesEnvironmentOverride(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "admin-state")
	t.Setenv(adminDataDirEnv, dir)

	if got := adminDataDir(); got != dir {
		t.Fatalf("expected admin data dir %q, got %q", dir, got)
	}
	if got := revisionsDir(); got != filepath.Join(dir, "revisions") {
		t.Fatalf("expected revisions dir under override, got %q", got)
	}
	if got := proposalsDir(); got != filepath.Join(dir, "proposals") {
		t.Fatalf("expected proposals dir under override, got %q", got)
	}
}

func TestManagementBackgroundWorkersCanBeDisabledByEnvironment(t *testing.T) {
	t.Setenv(managementBackgroundWorkersDisabledEnv, "true")
	if managementBackgroundWorkersEnabledByDefault() {
		t.Fatalf("expected management background workers to be disabled")
	}

	t.Setenv(managementBackgroundWorkersDisabledEnv, "")
	if !managementBackgroundWorkersEnabledByDefault() {
		t.Fatalf("expected management background workers to be enabled by default")
	}
}

func TestWithBackgroundWorkersOverridesDefault(t *testing.T) {
	api := &ManagementAPI{backgroundWorkersEnabled: true}

	WithBackgroundWorkers(false)(api)

	if api.backgroundWorkersEnabled {
		t.Fatalf("expected management background workers option to disable workers")
	}
}
