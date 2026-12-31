package main

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestDiscoverCertBundleInDirs(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"ca.crt", "client.crt", "client.key"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	bundle, err := discoverCertBundleInDirs([]string{filepath.Join(dir, "missing"), dir})
	if err != nil {
		t.Fatalf("discover bundle: %v", err)
	}

	if bundle.Dir != dir {
		t.Fatalf("expected dir %q, got %q", dir, bundle.Dir)
	}
	if bundle.CAFile != filepath.Join(dir, "ca.crt") {
		t.Fatalf("unexpected CA file: %s", bundle.CAFile)
	}
	if bundle.CertFile != filepath.Join(dir, "client.crt") {
		t.Fatalf("unexpected cert file: %s", bundle.CertFile)
	}
	if bundle.KeyFile != filepath.Join(dir, "client.key") {
		t.Fatalf("unexpected key file: %s", bundle.KeyFile)
	}
}

func TestInstallCertBundle(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	now := time.Now()
	caPath, certPath, keyPath := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))

	ctx, err := installCertBundle("Docker Prod", certBundle{
		Dir:      filepath.Dir(caPath),
		CAFile:   caPath,
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err != nil {
		t.Fatalf("install bundle: %v", err)
	}

	baseDir := filepath.Join(home, ".iket", "certs", "contexts", "docker-prod")
	generationDir := filepath.Dir(ctx.CertFile)
	if filepath.Dir(generationDir) != baseDir || !strings.HasPrefix(filepath.Base(generationDir), "v-") {
		t.Fatalf("expected an immutable generation below %s, got %s", baseDir, generationDir)
	}
	if ctx.CAFile != filepath.Join(generationDir, "ca.crt") ||
		ctx.CertFile != filepath.Join(generationDir, "client.crt") ||
		ctx.KeyFile != filepath.Join(generationDir, "client.key") {
		t.Fatalf("unexpected generation paths: %+v", ctx)
	}

	data, err := os.ReadFile(ctx.KeyFile)
	if err != nil {
		t.Fatalf("read installed key: %v", err)
	}
	wantKey := readTestPEM(t, keyPath)
	if string(data) != wantKey {
		t.Fatal("installed private key content differs from source bundle")
	}
	info, err := os.Stat(ctx.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("expected installed private key mode 0600, got %04o", got)
	}
}
func TestTopLevelCommandName(t *testing.T) {
	root := &cobra.Command{Use: "iket"}
	setup := &cobra.Command{Use: "setup"}
	docker := &cobra.Command{Use: "docker"}
	root.AddCommand(setup)
	setup.AddCommand(docker)

	if got := topLevelCommandName(docker); got != "setup" {
		t.Fatalf("expected top-level command name setup, got %q", got)
	}
}

func TestAnnotateVerifyContextErrorAddsSANHint(t *testing.T) {
	ctx := Context{ServerURL: "https://103.16.199.4:8443"}
	err := annotateVerifyContextError(ctx, &url.Error{
		Op:  "Get",
		URL: ctx.ServerURL,
		Err: errors.New(`tls: failed to verify certificate: x509: certificate is valid for 127.0.0.1, not 103.16.199.4`),
	})
	if !strings.Contains(err.Error(), "serverNames/serverIPs") {
		t.Fatalf("expected SAN guidance in error, got: %v", err)
	}
}

 
func TestInstallCertBundleTightensExistingPrivateKeyPermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	targetDir := filepath.Join(home, ".iket", "certs", "contexts", "prod")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatalf("create managed directory: %v", err)
	}
	existingKey := filepath.Join(targetDir, "client.key")
	if err := os.WriteFile(existingKey, []byte("old-key"), 0644); err != nil {
		t.Fatalf("write existing key: %v", err)
	}

	now := time.Now()
	caPath, certPath, keyPath := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	ctx, err := installCertBundle("prod", certBundle{
		CAFile: caPath,
		CertFile: certPath,
		KeyFile: keyPath,
	})
	if err != nil {
		t.Fatalf("install bundle: %v", err)
	}
	for path, want := range map[string]os.FileMode{
		existingKey: 0600,
		ctx.KeyFile: 0600,
		filepath.Dir(ctx.KeyFile): 0700,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", path, got, want)
		}
	}
}
func TestWriteManagedContextCertsTightensExistingPrivateKeyPermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	targetDir := filepath.Join(home, ".iket", "certs", "contexts", "remote")
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		t.Fatalf("create managed directory: %v", err)
	}
	legacyKey := filepath.Join(targetDir, "client.key")
	if err := os.WriteFile(legacyKey, []byte("old-key"), 0644); err != nil {
		t.Fatalf("write legacy key: %v", err)
	}

	now := time.Now()
	caPath, certPath, keyPath := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
	ctx, err := writeManagedContextCerts("remote", readTestPEM(t, caPath), readTestPEM(t, certPath), readTestPEM(t, keyPath))
	if err != nil {
		t.Fatalf("write managed context certs: %v", err)
	}
	for path, want := range map[string]os.FileMode{
		legacyKey: 0600,
		ctx.KeyFile: 0600,
		filepath.Dir(ctx.KeyFile): 0700,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", path, got, want)
		}
	}
}
