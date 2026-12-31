package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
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

	sourceDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sourceDir, "ca.crt"), []byte("ca"), 0644); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "client.crt"), []byte("cert"), 0644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "client.key"), []byte("key"), 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	ctx, err := installCertBundle("Docker Prod", certBundle{
		Dir:      sourceDir,
		CAFile:   filepath.Join(sourceDir, "ca.crt"),
		CertFile: filepath.Join(sourceDir, "client.crt"),
		KeyFile:  filepath.Join(sourceDir, "client.key"),
	})
	if err != nil {
		t.Fatalf("install bundle: %v", err)
	}

	expectedDir := filepath.Join(home, ".iket", "certs", "contexts", "docker-prod")
	if ctx.CAFile != filepath.Join(expectedDir, "ca.crt") {
		t.Fatalf("unexpected installed CA path: %s", ctx.CAFile)
	}
	if ctx.CertFile != filepath.Join(expectedDir, "client.crt") {
		t.Fatalf("unexpected installed cert path: %s", ctx.CertFile)
	}
	if ctx.KeyFile != filepath.Join(expectedDir, "client.key") {
		t.Fatalf("unexpected installed key path: %s", ctx.KeyFile)
	}

	data, err := os.ReadFile(ctx.KeyFile)
	if err != nil {
		t.Fatalf("read installed key: %v", err)
	}
	if string(data) != "key" {
		t.Fatalf("unexpected key contents: %q", string(data))
	}
}

func TestWriteManagedContextCertsUsesSDKStrictModes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	ctx, err := writeManagedContextCerts("Remote Prod", "ca-pem", "cert-pem", "key-pem")
	if err != nil {
		t.Fatalf("writeManagedContextCerts returned error: %v", err)
	}

	expectedDir := filepath.Join(home, ".iket", "certs", "contexts", "remote-prod")
	if ctx.CAFile != filepath.Join(expectedDir, "ca.crt") {
		t.Fatalf("unexpected CA file: %s", ctx.CAFile)
	}
	if ctx.CertFile != filepath.Join(expectedDir, "client.crt") {
		t.Fatalf("unexpected cert file: %s", ctx.CertFile)
	}
	if ctx.KeyFile != filepath.Join(expectedDir, "client.key") {
		t.Fatalf("unexpected key file: %s", ctx.KeyFile)
	}
	if got := readTestFile(t, ctx.KeyFile); got != "key-pem" {
		t.Fatalf("unexpected key contents: %q", got)
	}
	if runtime.GOOS != "windows" {
		assertTestFileMode(t, ctx.KeyFile, 0600)
	}
}

func TestSaveContextEntryWaitsForConfigLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	lockPath := filepath.Join(configDir, "cli-config.yaml.lock")
	if err := os.WriteFile(lockPath, []byte("held\n"), 0600); err != nil {
		t.Fatalf("write lock file: %v", err)
	}

	oldTimeout := cliConfigLockTimeout
	oldPoll := cliConfigLockPollInterval
	oldStaleAfter := cliConfigLockStaleAfter
	cliConfigLockTimeout = 50 * time.Millisecond
	cliConfigLockPollInterval = 5 * time.Millisecond
	cliConfigLockStaleAfter = time.Hour
	defer func() {
		cliConfigLockTimeout = oldTimeout
		cliConfigLockPollInterval = oldPoll
		cliConfigLockStaleAfter = oldStaleAfter
	}()

	err := saveContextEntry("prod", Context{ServerURL: "https://gateway.example.com"}, true)
	if err == nil {
		t.Fatalf("expected lock timeout")
	}
	if !strings.Contains(err.Error(), "timed out waiting for CLI config lock") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSaveContextEntryRecoversStaleConfigLock(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	lockPath := filepath.Join(configDir, "cli-config.yaml.lock")
	if err := os.WriteFile(lockPath, []byte("pid: 1\ncreated_at: 2000-01-01T00:00:00Z\n"), 0600); err != nil {
		t.Fatalf("write lock file: %v", err)
	}
	oldLockTime := time.Now().Add(-time.Hour)
	if err := os.Chtimes(lockPath, oldLockTime, oldLockTime); err != nil {
		t.Fatalf("age lock file: %v", err)
	}

	oldTimeout := cliConfigLockTimeout
	oldPoll := cliConfigLockPollInterval
	oldStaleAfter := cliConfigLockStaleAfter
	cliConfigLockTimeout = 250 * time.Millisecond
	cliConfigLockPollInterval = 5 * time.Millisecond
	cliConfigLockStaleAfter = 10 * time.Millisecond
	defer func() {
		cliConfigLockTimeout = oldTimeout
		cliConfigLockPollInterval = oldPoll
		cliConfigLockStaleAfter = oldStaleAfter
	}()

	err := saveContextEntry("prod", Context{ServerURL: "https://gateway.example.com"}, true)
	if err != nil {
		t.Fatalf("saveContextEntry returned error: %v", err)
	}
	cfg, err := loadCLIConfig()
	if err != nil {
		t.Fatalf("loadCLIConfig returned error: %v", err)
	}
	ctx, ok := cfg.Contexts["prod"]
	if !ok {
		t.Fatalf("saved context not found: %+v", cfg.Contexts)
	}
	if ctx.ServerURL != "https://gateway.example.com" {
		t.Fatalf("unexpected context: %+v", ctx)
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected lock file cleanup, got err=%v", err)
	}
}

func TestValidateContextServerFingerprintAcceptsMatchingCA(t *testing.T) {
	caPEM, wantFingerprint := testCertificatePEM(t)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, []byte(caPEM), 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}

	err := validateContextServerFingerprint(Context{
		CAFile:            caFile,
		ServerFingerprint: strings.ToUpper(wantFingerprint),
	})
	if err != nil {
		t.Fatalf("validateContextServerFingerprint returned error: %v", err)
	}
}

func TestValidateContextServerFingerprintRejectsCAMismatch(t *testing.T) {
	caPEM, wantFingerprint := testCertificatePEM(t)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, []byte(caPEM), 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	badFingerprint := "sha256:" + strings.Repeat("0", 64)
	if badFingerprint == wantFingerprint {
		t.Fatalf("test setup produced matching bad fingerprint")
	}

	err := validateContextServerFingerprint(Context{
		CAFile:            caFile,
		ServerFingerprint: badFingerprint,
	})
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match CA file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateContextServerFingerprintSkipsLegacyContext(t *testing.T) {
	err := validateContextServerFingerprint(Context{
		CAFile: filepath.Join(t.TempDir(), "missing-ca.crt"),
	})
	if err != nil {
		t.Fatalf("expected legacy context without fingerprint to skip drift check, got: %v", err)
	}
}

func TestValidateContextLiveInstanceIDAcceptsMatch(t *testing.T) {
	err := validateContextLiveInstanceID(
		Context{InstanceID: "prod-01"},
		[]byte(`{"status":"running","instance_id":"prod-01"}`),
	)
	if err != nil {
		t.Fatalf("validateContextLiveInstanceID returned error: %v", err)
	}
}

func TestValidateContextLiveInstanceIDRejectsMismatch(t *testing.T) {
	err := validateContextLiveInstanceID(
		Context{InstanceID: "prod-01"},
		[]byte(`{"status":"running","instance_id":"staging-01"}`),
	)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "stored instance_id does not match") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateContextLiveInstanceIDRequiresLiveIDWhenExpected(t *testing.T) {
	err := validateContextLiveInstanceID(
		Context{InstanceID: "prod-01"},
		[]byte(`{"status":"running"}`),
	)
	if err == nil {
		t.Fatalf("expected missing instance id error")
	}
	if !strings.Contains(err.Error(), "did not include instance_id") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateContextLiveInstanceIDSkipsLegacyContext(t *testing.T) {
	if err := validateContextLiveInstanceID(Context{}, []byte(`not json`)); err != nil {
		t.Fatalf("expected legacy context without instance id to skip live check, got: %v", err)
	}
}

func TestVerifyCLIContextChecksReachabilityForLegacyContext(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.URL.Path != "/api/v1/gateway/status" {
			t.Fatalf("unexpected status path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"status":"running"}`))
	}))
	defer server.Close()

	if err := verifyCLIContext(Context{ServerURL: server.URL}); err != nil {
		t.Fatalf("verifyCLIContext returned error: %v", err)
	}
	if !called {
		t.Fatalf("expected legacy context verification to check gateway reachability")
	}
}

func TestApplyContextIdentityMetadataDerivesFingerprintFromCA(t *testing.T) {
	caPEM, wantFingerprint := testCertificatePEM(t)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, []byte(caPEM), 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	ctx := Context{CAFile: caFile}

	if err := applyContextIdentityMetadata(&ctx, " prod-01 ", "", true); err != nil {
		t.Fatalf("applyContextIdentityMetadata returned error: %v", err)
	}
	if ctx.InstanceID != "prod-01" {
		t.Fatalf("expected trimmed instance id, got %q", ctx.InstanceID)
	}
	if ctx.ServerFingerprint != wantFingerprint {
		t.Fatalf("expected derived fingerprint %q, got %q", wantFingerprint, ctx.ServerFingerprint)
	}
}

func TestApplyContextIdentityMetadataRejectsMismatchedFingerprint(t *testing.T) {
	caPEM, wantFingerprint := testCertificatePEM(t)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, []byte(caPEM), 0600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	badFingerprint := "sha256:" + strings.Repeat("0", 64)
	if badFingerprint == wantFingerprint {
		t.Fatalf("test setup produced matching bad fingerprint")
	}
	ctx := Context{CAFile: caFile}

	err := applyContextIdentityMetadata(&ctx, "", badFingerprint, true)
	if err == nil {
		t.Fatalf("expected mismatch error")
	}
	if !strings.Contains(err.Error(), "server_fingerprint does not match CA file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestContextAddExposesIdentityFlags(t *testing.T) {
	root := &cobra.Command{Use: "iket"}
	initContextCmd(root)

	cmd, _, err := root.Find([]string{"context", "add"})
	if err != nil {
		t.Fatalf("find context add command: %v", err)
	}
	for _, name := range []string{"instance-id", "server-fingerprint"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Fatalf("expected context add to expose --%s", name)
		}
	}
}

func TestCertImportExposesIdentityFlags(t *testing.T) {
	root := &cobra.Command{Use: "iket"}
	initCertCmd(root)

	cmd, _, err := root.Find([]string{"cert", "import"})
	if err != nil {
		t.Fatalf("find cert import command: %v", err)
	}
	for _, name := range []string{"instance-id", "server-fingerprint"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Fatalf("expected cert import to expose --%s", name)
		}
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

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func assertTestFileMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("unexpected mode for %s: got %04o, want %04o", path, got, want)
	}
}
