package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPlanManagedCertificateCleanupProtectsReferencesAndRetainsRollback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	newGeneration := func() Context {
		t.Helper()
		ctx, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	oldest := newGeneration()
	time.Sleep(10 * time.Millisecond)
	latest := newGeneration()
	time.Sleep(10 * time.Millisecond)
	referenced := newGeneration()

	cfg := &CLIConfig{CurrentContext: "prod", Contexts: map[string]Context{
		"prod": {ServerURL: "https://gateway.example", CAFile: referenced.CAFile, CertFile: referenced.CertFile, KeyFile: referenced.KeyFile},
		"staging": {ServerURL: "https://staging.example", CertFile: oldest.CertFile},
	}}
	plan, err := planManagedCertificateCleanup("prod", cfg, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	actions := make(map[string]string, len(plan))
	reasons := make(map[string]string, len(plan))
	for _, item := range plan {
		actions[item.Name] = item.Action
		reasons[item.Name] = item.Reason
	}
	oldestName := filepath.Base(filepath.Dir(oldest.CertFile))
	latestName := filepath.Base(filepath.Dir(latest.CertFile))
	referencedName := filepath.Base(filepath.Dir(referenced.CertFile))
	if actions[oldestName] != "protected" {
		t.Fatalf("cross-context reference must protect oldest generation, got %q (%s)", actions[oldestName], reasons[oldestName])
	}
	if actions[latestName] != "retain" {
		t.Fatalf("newest valid unreferenced generation must be retained, got %q", actions[latestName])
	}
	if actions[referencedName] != "protected" {
		t.Fatalf("active generation must be protected, got %q", actions[referencedName])
	}
}

func TestPlanManagedCertificateCleanupMarksInvalidOrphans(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	baseDir, err := managedCertDirForContext("prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		t.Fatal(err)
	}
	invalidName := "v-0123456789abcdef0123456789abcdef"
	if err := os.Mkdir(filepath.Join(baseDir, invalidName), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
	plan, err := planManagedCertificateCleanup("prod", cfg, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || plan[0].Name != invalidName || plan[0].Action != "delete" {
		t.Fatalf("expected invalid orphan to be eligible for cleanup, got %+v", plan)
	}
}

func TestPlanManagedCertificateCleanupProtectsSymlinkGeneration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	baseDir, err := managedCertDirForContext("prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	name := "v-0123456789abcdef0123456789abcdef"
	if err := os.Symlink(outside, filepath.Join(baseDir, name)); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
	plan, err := planManagedCertificateCleanup("prod", cfg, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 1 || plan[0].Action != "protected" {
		t.Fatalf("symlink generation must be protected, got %+v", plan)
	}
}

func TestApplyManagedCertificateCleanupRemovesOnlyPlannedOrphans(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	orphan, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	rollback, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	keep, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &CLIConfig{CurrentContext: "prod", Contexts: map[string]Context{
		"prod": {ServerURL: "https://gateway.example", CAFile: keep.CAFile, CertFile: keep.CertFile, KeyFile: keep.KeyFile},
	}}
	orphanDir := filepath.Dir(orphan.CertFile)
	keepDir := filepath.Dir(keep.CertFile)
	// Make the orphan older so the keep-last policy selects the active generation
	// as the protected reference and the older unreferenced generation as eligible.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(orphanDir, old, old); err != nil {
		t.Fatal(err)
	}
	plan, err := planManagedCertificateCleanup("prod", cfg, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	removed, err := applyManagedCertificateCleanup("prod", plan)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed %d generations, want 1 (plan: %+v)", removed, plan)
	}
	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("orphan generation should be removed, stat err=%v", err)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("referenced generation must remain: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(rollback.CertFile)); err != nil {
		t.Fatalf("newest valid unreferenced rollback generation must remain: %v", err)
	}
}

func TestPlanManagedCertificateCleanupRejectsSymlinkedParentPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(home, ".iket")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
	if _, err := planManagedCertificateCleanup("prod", cfg, 1, time.Now()); err == nil {
		t.Fatal("expected symlinked managed parent directory to be rejected")
	}
}
