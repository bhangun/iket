package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestListManagedCertificateGenerationsReportsReferences(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	identity, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &CLIConfig{Contexts: map[string]Context{
		"prod": {ServerURL: "https://gateway.example", CAFile: identity.CAFile, CertFile: identity.CertFile, KeyFile: identity.KeyFile},
		"staging": {ServerURL: "https://staging.example", CertFile: identity.CertFile},
	}}
	generations, err := listManagedCertificateGenerations("prod", cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(generations) != 1 {
		t.Fatalf("got %d generations, want 1", len(generations))
	}
	got := generations[0]
	if !got.Valid || got.Status != "healthy" {
		t.Fatalf("generation should be healthy: %+v", got)
	}
	if !got.Active {
		t.Fatal("generation referenced by selected context should be marked active")
	}
	if len(got.Referenced) != 2 || got.Referenced[0] != "prod" || got.Referenced[1] != "staging" {
		t.Fatalf("unexpected references: %v", got.Referenced)
	}
}

func TestRollbackManagedContextGenerationVerifiesBeforeMutation(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	identity, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	old := Context{ServerURL: "https://gateway.example", CAFile: "/old/ca.crt", CertFile: "/old/client.crt", KeyFile: "/old/client.key", Strict: true}
	cfg := &CLIConfig{CurrentContext: "other", Contexts: map[string]Context{"prod": old}}
	verifyErr := errors.New("gateway denied identity")
	err = rollbackManagedContextGeneration(cfg, "prod", filepath.Base(filepath.Dir(identity.CertFile)), func(candidate Context) error {
		if candidate.ServerURL != old.ServerURL || candidate.Strict != old.Strict || candidate.CertFile != identity.CertFile {
			t.Fatalf("verification received incorrect candidate: %+v", candidate)
		}
		return verifyErr
	})
	if !errors.Is(err, verifyErr) {
		t.Fatalf("expected gateway verification error, got %v", err)
	}
	if cfg.Contexts["prod"] != old {
		t.Fatalf("failed verification mutated context: %+v", cfg.Contexts["prod"])
	}
	if cfg.CurrentContext != "other" {
		t.Fatalf("rollback changed current context: %q", cfg.CurrentContext)
	}
}

func TestRollbackManagedContextGenerationActivatesVerifiedIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	identity, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
	if err != nil {
		t.Fatal(err)
	}
	old := Context{ServerURL: "https://gateway.example", Strict: true, SkipVerify: false}
	cfg := &CLIConfig{CurrentContext: "other", Contexts: map[string]Context{"prod": old}}
	generation := filepath.Base(filepath.Dir(identity.CertFile))
	if err := rollbackManagedContextGeneration(cfg, "prod", generation, func(candidate Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	got := cfg.Contexts["prod"]
	if got.CAFile != identity.CAFile || got.CertFile != identity.CertFile || got.KeyFile != identity.KeyFile {
		t.Fatalf("certificate paths were not activated: %+v", got)
	}
	if got.ServerURL != old.ServerURL || got.Strict != old.Strict || got.SkipVerify != old.SkipVerify {
		t.Fatalf("non-certificate context settings changed: %+v", got)
	}
	if cfg.CurrentContext != "other" {
		t.Fatalf("rollback unexpectedly changed active CLI context: %q", cfg.CurrentContext)
	}
}

func TestRollbackManagedContextGenerationRejectsTraversalAndSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
	if err := rollbackManagedContextGeneration(cfg, "prod", "../outside", func(Context) error { return nil }); err == nil {
		t.Fatal("expected generation traversal to be rejected")
	}

	baseDir, err := managedCertDirForContext("prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(baseDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(baseDir, "v-0123456789abcdef0123456789abcdef")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := rollbackManagedContextGeneration(cfg, "prod", "v-0123456789abcdef0123456789abcdef", func(Context) error { return nil }); err == nil {
		t.Fatal("expected symlink generation directory to be rejected")
	}
}


func TestManagedCertificateReadOperationsRejectSymlinkedParents(t *testing.T) {
	for _, component := range []string{".iket", filepath.Join(".iket", "certs"), filepath.Join(".iket", "certs", "contexts")} {
		t.Run(component, func(t *testing.T) {
			home := t.TempDir()
			outside := t.TempDir()
			t.Setenv("HOME", home)
			parts := strings.Split(component, string(os.PathSeparator))
			parent := home
			for _, part := range parts[:len(parts)-1] {
				parent = filepath.Join(parent, part)
				if err := os.Mkdir(parent, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(outside, filepath.Join(parent, parts[len(parts)-1])); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			cfg := &CLIConfig{Contexts: map[string]Context{"prod": {ServerURL: "https://gateway.example"}}}
			if _, err := listManagedCertificateGenerations("prod", cfg, time.Now()); err == nil {
				t.Fatal("generation inventory must reject symlinked managed parents")
			}
			err := rollbackManagedContextGeneration(cfg, "prod", "v-0123456789abcdef0123456789abcdef", func(Context) error {
				t.Fatal("gateway verification must not run for an unsafe managed root")
				return nil
			})
			if err == nil {
				t.Fatal("certificate rollback must reject symlinked managed parents")
			}
			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("read-only operations unexpectedly wrote outside the managed root: %v", entries)
			}
		})
	}
}

func TestDiscardStagedManagedContextCertsDoesNotFollowSymlinkedRoot(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Symlink(outside, filepath.Join(home, ".iket")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	generationDir := filepath.Join(outside, "certs", "contexts", "prod", "v-0123456789abcdef0123456789abcdef")
	if err := os.MkdirAll(generationDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(generationDir, "client.crt")
	if err := os.WriteFile(certPath, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	discardStagedManagedContextCerts("prod", Context{CertFile: certPath})
	if _, err := os.Stat(generationDir); err != nil {
		t.Fatalf("cleanup must not follow a symlinked managed root: %v", err)
	}
}
