package api_client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestSaveCLIContextCreatesConfigWithStrictPermissions(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	saved, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "prod",
		Activate: true,
		Context: CLIContext{
			ServerURL:         " https://gateway.example.com:8443 ",
			CAFile:            " /secure/ca.crt ",
			CertFile:          "/secure/client.crt",
			KeyFile:           "/secure/client.key",
			InstanceID:        " iket-prod ",
			ServerFingerprint: " SHA256:AA:BB:CC ",
			Strict:            true,
		},
	})
	if err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}
	if saved.ConfigPath != filepath.Join(home, ".iket", "cli-config.yaml") {
		t.Fatalf("unexpected config path: %s", saved.ConfigPath)
	}
	if runtime.GOOS != "windows" {
		assertFileMode(t, filepath.Join(home, ".iket"), 0700)
		assertFileMode(t, saved.ConfigPath, 0600)
	}
	assertNoTempFiles(t, filepath.Join(home, ".iket"))

	ctx, err := LoadCLIContext("")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.InstanceID != "iket-prod" || ctx.ServerFingerprint != "sha256:aabbcc" || !ctx.Strict {
		t.Fatalf("unexpected saved context metadata: %+v", ctx)
	}

	var cfg cliConfig
	data, err := os.ReadFile(saved.ConfigPath)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse saved config: %v", err)
	}
	if cfg.CurrentContext != "prod" {
		t.Fatalf("expected active context prod, got %q", cfg.CurrentContext)
	}
}

func TestSaveCLIContextRejectsExistingWithoutOverwrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	_, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "prod",
		Context: CLIContext{
			ServerURL: "https://one.example.com",
		},
	})
	if err != nil {
		t.Fatalf("initial SaveCLIContext returned error: %v", err)
	}

	_, err = SaveCLIContext(SaveCLIContextRequest{
		Name: "prod",
		Context: CLIContext{
			ServerURL: "https://two.example.com",
		},
	})
	if err == nil {
		t.Fatalf("expected existing context rejection")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}

	ctx, err := LoadCLIContext("prod")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://one.example.com" {
		t.Fatalf("context was overwritten unexpectedly: %+v", ctx)
	}
}

func TestListUseAndDeleteCLIContexts(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "zeta",
		Activate: true,
		Context: CLIContext{
			ServerURL:         "https://zeta.example.com",
			ServerFingerprint: "SHA256:AA:BB",
			Strict:            true,
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext zeta returned error: %v", err)
	}
	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "alpha",
		Context: CLIContext{
			ServerURL: "https://alpha.example.com",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext alpha returned error: %v", err)
	}

	list, err := ListCLIContexts()
	if err != nil {
		t.Fatalf("ListCLIContexts returned error: %v", err)
	}
	if list.ConfigPath != filepath.Join(home, ".iket", "cli-config.yaml") {
		t.Fatalf("unexpected config path: %s", list.ConfigPath)
	}
	if list.CurrentContext != "zeta" || len(list.Contexts) != 2 {
		t.Fatalf("unexpected initial context list: %+v", list)
	}
	if list.Contexts[0].Name != "alpha" || list.Contexts[0].Active || list.Contexts[1].Name != "zeta" || !list.Contexts[1].Active {
		t.Fatalf("expected sorted contexts with zeta active, got %+v", list.Contexts)
	}
	if !list.Contexts[1].Context.Strict || list.Contexts[1].Context.ServerFingerprint != "sha256:aabb" {
		t.Fatalf("expected normalized zeta metadata, got %+v", list.Contexts[1].Context)
	}

	used, err := UseCLIContext("alpha")
	if err != nil {
		t.Fatalf("UseCLIContext returned error: %v", err)
	}
	if used.Name != "alpha" || used.Context.ServerURL != "https://alpha.example.com" {
		t.Fatalf("unexpected used context: %+v", used)
	}
	current, err := LoadCLIContext("")
	if err != nil {
		t.Fatalf("LoadCLIContext current returned error: %v", err)
	}
	if current.ServerURL != "https://alpha.example.com" {
		t.Fatalf("expected alpha as current context, got %+v", current)
	}

	deleted, err := DeleteCLIContext("alpha")
	if err != nil {
		t.Fatalf("DeleteCLIContext alpha returned error: %v", err)
	}
	if deleted.Name != "alpha" || deleted.Context.ServerURL != "https://alpha.example.com" || deleted.CurrentContext != "zeta" {
		t.Fatalf("unexpected deleted alpha result: %+v", deleted)
	}
	current, err = LoadCLIContext("")
	if err != nil {
		t.Fatalf("LoadCLIContext current after delete returned error: %v", err)
	}
	if current.ServerURL != "https://zeta.example.com" {
		t.Fatalf("expected zeta fallback after deleting current context, got %+v", current)
	}

	deleted, err = DeleteCLIContext("zeta")
	if err != nil {
		t.Fatalf("DeleteCLIContext zeta returned error: %v", err)
	}
	if deleted.CurrentContext != "" {
		t.Fatalf("expected no active context after deleting last context, got %+v", deleted)
	}
	list, err = ListCLIContexts()
	if err != nil {
		t.Fatalf("ListCLIContexts after deleting all returned error: %v", err)
	}
	if list.CurrentContext != "default" || len(list.Contexts) != 1 || list.Contexts[0].Name != "default" || !list.Contexts[0].Active {
		t.Fatalf("expected CLI-compatible default context list, got %+v", list)
	}
	if list.Contexts[0].Context.ServerURL != "http://localhost:8080" {
		t.Fatalf("expected local default server URL, got %+v", list.Contexts[0].Context)
	}
}

func TestListCLIContextsUsesDefaultWhenConfigMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	list, err := ListCLIContexts()
	if err != nil {
		t.Fatalf("ListCLIContexts returned error: %v", err)
	}
	if list.ConfigPath != filepath.Join(home, ".iket", "cli-config.yaml") {
		t.Fatalf("unexpected config path: %s", list.ConfigPath)
	}
	if list.CurrentContext != "default" || len(list.Contexts) != 1 || list.Contexts[0].Name != "default" || !list.Contexts[0].Active {
		t.Fatalf("expected synthetic default context list, got %+v", list)
	}
	if list.Contexts[0].Context.ServerURL != "http://localhost:8080" {
		t.Fatalf("expected local default server URL, got %+v", list.Contexts[0].Context)
	}
}

func TestUseCLIContextUsesSyntheticDefaultWhenConfigMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	used, err := UseCLIContext("default")
	if err != nil {
		t.Fatalf("UseCLIContext returned error: %v", err)
	}
	if used.Name != "default" || used.Context.ServerURL != "http://localhost:8080" {
		t.Fatalf("unexpected used context: %+v", used)
	}
	if used.ConfigPath != filepath.Join(home, ".iket", "cli-config.yaml") {
		t.Fatalf("unexpected config path: %s", used.ConfigPath)
	}

	current, err := LoadCLIContext("")
	if err != nil {
		t.Fatalf("LoadCLIContext current returned error: %v", err)
	}
	if current.ServerURL != "http://localhost:8080" {
		t.Fatalf("expected persisted default context, got %+v", current)
	}
}

func TestDeleteCLIContextDeletesSyntheticDefaultWhenConfigMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	deleted, err := DeleteCLIContext("default")
	if err != nil {
		t.Fatalf("DeleteCLIContext returned error: %v", err)
	}
	if deleted.Name != "default" || deleted.Context.ServerURL != "http://localhost:8080" || deleted.CurrentContext != "" {
		t.Fatalf("unexpected deleted context: %+v", deleted)
	}

	list, err := ListCLIContexts()
	if err != nil {
		t.Fatalf("ListCLIContexts returned error: %v", err)
	}
	if list.CurrentContext != "default" || len(list.Contexts) != 1 || list.Contexts[0].Name != "default" || !list.Contexts[0].Active {
		t.Fatalf("expected synthetic default context after deleting last context, got %+v", list)
	}
}

func TestLoadCLIContextKeepsStrictMissingConfigBehavior(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	_, err := LoadCLIContext("")
	if err == nil {
		t.Fatalf("expected strict missing config error")
	}
	if !strings.Contains(err.Error(), "read CLI config") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestListCLIContextsMigratesLegacyConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "cli-config.yaml"), []byte(`
server_url: https://legacy.example.com
ca_file: /legacy/ca.crt
cert_file: /legacy/client.crt
key_file: /legacy/client.key
skip_verify: true
`), 0600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	list, err := ListCLIContexts()
	if err != nil {
		t.Fatalf("ListCLIContexts returned error: %v", err)
	}
	if list.CurrentContext != "default" || len(list.Contexts) != 1 || list.Contexts[0].Name != "default" || !list.Contexts[0].Active {
		t.Fatalf("unexpected legacy context list: %+v", list)
	}
	if list.Contexts[0].Context.ServerURL != "https://legacy.example.com" || !list.Contexts[0].Context.SkipVerify {
		t.Fatalf("legacy context was not normalized into list: %+v", list.Contexts[0].Context)
	}
}

func TestLoadCLIContextWithEnvOverridesUsesEnvWithoutConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("IKET_SERVER_URL", " https://env.example.com:8443 ")
	t.Setenv("IKET_CERT_FILE", "~/certs/client.crt")
	t.Setenv("IKET_KEY_FILE", "~/certs/client.key")
	t.Setenv("IKET_CA_FILE", "~/certs/ca.crt")
	t.Setenv("IKET_SKIP_VERIFY", "true")
	t.Setenv("IKET_INSTANCE_ID", " env-prod ")
	t.Setenv("IKET_SERVER_FINGERPRINT", " SHA256:AA:BB:CC ")

	ctx, err := LoadCLIContextWithEnvOverrides("")
	if err != nil {
		t.Fatalf("LoadCLIContextWithEnvOverrides returned error: %v", err)
	}
	if ctx.ServerURL != "https://env.example.com:8443" || !ctx.SkipVerify {
		t.Fatalf("unexpected env override context: %+v", ctx)
	}
	if ctx.CAFile != filepath.Join(home, "certs", "ca.crt") || ctx.CertFile != filepath.Join(home, "certs", "client.crt") || ctx.KeyFile != filepath.Join(home, "certs", "client.key") {
		t.Fatalf("expected expanded env file paths, got %+v", ctx)
	}
	if ctx.InstanceID != "env-prod" || ctx.ServerFingerprint != "sha256:aabbcc" {
		t.Fatalf("expected normalized env identity metadata, got %+v", ctx)
	}
}

func TestLoadCLIContextWithEnvOverridesFallsBackToConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForSDKTest(t, "IKET_SERVER_URL")

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "prod",
		Activate: true,
		Context: CLIContext{
			ServerURL: "https://gateway.example.com:8443",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	ctx, err := LoadCLIContextWithEnvOverrides("")
	if err != nil {
		t.Fatalf("LoadCLIContextWithEnvOverrides returned error: %v", err)
	}
	if ctx.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("expected config fallback, got %+v", ctx)
	}
}

func TestLoadCLIContextWithEnvOverridesUsesDefaultWhenConfigMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForSDKTest(t, "IKET_SERVER_URL")

	ctx, err := LoadCLIContextWithEnvOverrides("")
	if err != nil {
		t.Fatalf("LoadCLIContextWithEnvOverrides returned error: %v", err)
	}
	if ctx.ServerURL != "http://localhost:8080" {
		t.Fatalf("expected local default context, got %+v", ctx)
	}
}

func TestLoadCLIContextWithEnvOverridesFallsBackWhenCurrentMissing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForSDKTest(t, "IKET_SERVER_URL")
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "cli-config.yaml"), []byte(`
current_context: missing
contexts:
  zeta:
    server_url: https://zeta.example.com
  alpha:
    server_url: https://alpha.example.com
`), 0600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, err := LoadCLIContextWithEnvOverrides("")
	if err != nil {
		t.Fatalf("LoadCLIContextWithEnvOverrides returned error: %v", err)
	}
	if ctx.ServerURL != "https://alpha.example.com" {
		t.Fatalf("expected deterministic first context fallback, got %+v", ctx)
	}
}

func TestLoadCLIContextWithEnvOverridesRejectsExplicitMissingContext(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	unsetEnvForSDKTest(t, "IKET_SERVER_URL")

	_, err := LoadCLIContextWithEnvOverrides("prod")
	if err == nil {
		t.Fatalf("expected explicit missing context error")
	}
	if !strings.Contains(err.Error(), `CLI context "prod" not found`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSaveCLIContextWaitsForConfigLock(t *testing.T) {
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

	_, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "prod",
		Context: CLIContext{
			ServerURL: "https://gateway.example.com",
		},
	})
	if err == nil {
		t.Fatalf("expected lock timeout")
	}
	if !strings.Contains(err.Error(), "timed out waiting for CLI config lock") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSaveCLIContextRecoversStaleConfigLock(t *testing.T) {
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

	_, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "prod",
		Context: CLIContext{
			ServerURL: "https://gateway.example.com",
		},
	})
	if err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}
	ctx, err := LoadCLIContext("prod")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gateway.example.com" {
		t.Fatalf("unexpected context: %+v", ctx)
	}
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected lock file cleanup, got err=%v", err)
	}
}

func TestSaveCLIContextMigratesLegacyConfigBeforeWriting(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	configDir := filepath.Join(home, ".iket")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "cli-config.yaml"), []byte(`
server_url: https://legacy.example.com
ca_file: /legacy/ca.crt
cert_file: /legacy/client.crt
key_file: /legacy/client.key
`), 0600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name: "prod",
		Context: CLIContext{
			ServerURL: "https://prod.example.com",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	legacy, err := LoadCLIContext("default")
	if err != nil {
		t.Fatalf("LoadCLIContext default returned error: %v", err)
	}
	if legacy.ServerURL != "https://legacy.example.com" {
		t.Fatalf("legacy context was not preserved: %+v", legacy)
	}
}

func TestNewVerifiedFromCLIContextAcceptsExpectedMetadata(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != statusPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewEncoder(w).Encode(GatewayStatus{
			Status:     "ok",
			InstanceID: "iket-prod",
		}); err != nil {
			t.Fatalf("encode status: %v", err)
		}
	}))
	defer server.Close()

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "prod",
		Activate: true,
		Context: CLIContext{
			ServerURL:  server.URL,
			InstanceID: "iket-prod",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	client, err := NewVerifiedFromCLIContext(context.Background(), "")
	if err != nil {
		t.Fatalf("NewVerifiedFromCLIContext returned error: %v", err)
	}
	if client.ExpectedInstanceID != "iket-prod" {
		t.Fatalf("expected instance metadata to be carried, got %q", client.ExpectedInstanceID)
	}
}

func TestNewVerifiedFromCLIContextRejectsInstanceMismatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != statusPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewEncoder(w).Encode(GatewayStatus{
			Status:     "ok",
			InstanceID: "iket-staging",
		}); err != nil {
			t.Fatalf("encode status: %v", err)
		}
	}))
	defer server.Close()

	if _, err := SaveCLIContext(SaveCLIContextRequest{
		Name:     "prod",
		Activate: true,
		Context: CLIContext{
			ServerURL:  server.URL,
			InstanceID: "iket-prod",
		},
	}); err != nil {
		t.Fatalf("SaveCLIContext returned error: %v", err)
	}

	_, err := NewVerifiedFromCLIContext(context.Background(), "prod")
	if err == nil {
		t.Fatalf("expected instance mismatch")
	}
	if !strings.Contains(err.Error(), "verify CLI context identity") || !strings.Contains(err.Error(), "instance_id mismatch") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestNewVerifiedFromCLIContextOptionsUsesEnvOverridesAndBasicAuthEnv(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("IKET_ADMIN_USER", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD", "secret")
	t.Setenv("IKET_INSTANCE_ID", "iket-env")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "admin" || password != "secret" {
			t.Fatalf("unexpected Basic Auth credentials: ok=%t user=%q password=%q", ok, user, password)
		}
		if r.URL.Path != statusPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewEncoder(w).Encode(GatewayStatus{
			Status:     "ok",
			InstanceID: "iket-env",
		}); err != nil {
			t.Fatalf("encode status: %v", err)
		}
	}))
	defer server.Close()
	t.Setenv("IKET_SERVER_URL", server.URL)

	client, err := NewVerifiedFromCLIContextOptions(context.Background(), CLIContextClientOptions{
		UseEnvOverrides: true,
		UseBasicAuthEnv: true,
	})
	if err != nil {
		t.Fatalf("NewVerifiedFromCLIContextOptions returned error: %v", err)
	}
	if client.BaseURL != server.URL || client.ExpectedInstanceID != "iket-env" {
		t.Fatalf("expected env-backed verified client, got base=%q instance=%q", client.BaseURL, client.ExpectedInstanceID)
	}
}

func TestNewVerifiedFromCLIContextOptionsUsesDefaultScopedBasicAuthWithoutConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("IKET_ADMIN_USER", "global")
	t.Setenv("IKET_ADMIN_PASSWORD", "global-secret")
	t.Setenv("IKET_ADMIN_USER_DEFAULT", "admin")
	t.Setenv("IKET_ADMIN_PASSWORD_DEFAULT", "secret")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if !ok || user != "admin" || password != "secret" {
			t.Fatalf("expected default-scoped Basic Auth credentials, got ok=%t user=%q password=%q", ok, user, password)
		}
		if r.URL.Path != statusPath {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if err := json.NewEncoder(w).Encode(GatewayStatus{
			Status: "ok",
		}); err != nil {
			t.Fatalf("encode status: %v", err)
		}
	}))
	defer server.Close()
	t.Setenv("IKET_SERVER_URL", server.URL)

	client, err := NewVerifiedFromCLIContextOptions(context.Background(), CLIContextClientOptions{
		UseEnvOverrides: true,
		UseBasicAuthEnv: true,
	})
	if err != nil {
		t.Fatalf("NewVerifiedFromCLIContextOptions returned error: %v", err)
	}
	if client.BaseURL != server.URL {
		t.Fatalf("expected env-backed base URL %q, got %q", server.URL, client.BaseURL)
	}
}

func TestInstallEnrolledCLIContextWritesMaterialAndRegistersContext(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	installed, err := InstallEnrolledCLIContext(InstallEnrolledCLIContextRequest{
		Name:     "Remote Prod",
		Activate: true,
		Material: EnrolledClientMaterial{
			CAPEM:     "ca-pem",
			CertPEM:   "cert-pem",
			KeyPEM:    "key-pem",
			ServerURL: "https://gateway.example.com:8443",
			TrustMetadata: EnrollmentTrustMetadata{
				InstanceID:        "iket-prod",
				ServerFingerprint: "SHA256:DD:EE:FF",
			},
		},
	})
	if err != nil {
		t.Fatalf("InstallEnrolledCLIContext returned error: %v", err)
	}
	expectedDir := filepath.Join(home, ".iket", "certs", "contexts", "remote-prod")
	if installed.Files.Dir != expectedDir {
		t.Fatalf("unexpected material dir: %s", installed.Files.Dir)
	}
	assertFileContents(t, installed.Files.CAFile, "ca-pem")
	assertFileContents(t, installed.Files.CertFile, "cert-pem")
	assertFileContents(t, installed.Files.KeyFile, "key-pem")
	if runtime.GOOS != "windows" {
		assertFileMode(t, installed.Files.KeyFile, 0600)
	}

	ctx, err := LoadCLIContext("Remote Prod")
	if err != nil {
		t.Fatalf("LoadCLIContext returned error: %v", err)
	}
	if ctx.ServerURL != "https://gateway.example.com:8443" {
		t.Fatalf("unexpected server URL: %q", ctx.ServerURL)
	}
	if ctx.CAFile != installed.Files.CAFile || ctx.CertFile != installed.Files.CertFile || ctx.KeyFile != installed.Files.KeyFile {
		t.Fatalf("unexpected context file paths: %+v", ctx)
	}
	if ctx.InstanceID != "iket-prod" || ctx.ServerFingerprint != "sha256:ddeeff" {
		t.Fatalf("unexpected context identity metadata: %+v", ctx)
	}
}

func TestInstallEnrolledCLIContextRejectsExistingWithoutOverwrite(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	req := InstallEnrolledCLIContextRequest{
		Name: "remote",
		Material: EnrolledClientMaterial{
			CAPEM:     "ca-pem",
			CertPEM:   "cert-pem",
			KeyPEM:    "key-pem",
			ServerURL: "https://gateway.example.com:8443",
		},
	}
	if _, err := InstallEnrolledCLIContext(req); err != nil {
		t.Fatalf("initial InstallEnrolledCLIContext returned error: %v", err)
	}
	_, err := InstallEnrolledCLIContext(req)
	if err == nil {
		t.Fatalf("expected existing context rejection")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestInstallEnrolledCLIContextCleansMaterialWhenContextSaveFails(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	_, err := InstallEnrolledCLIContext(InstallEnrolledCLIContextRequest{
		Name: "remote",
		Material: EnrolledClientMaterial{
			CAPEM:   "ca-pem",
			CertPEM: "cert-pem",
			KeyPEM:  "key-pem",
		},
	})
	if err == nil {
		t.Fatalf("expected missing server URL error")
	}
	if !strings.Contains(err.Error(), "server_url") {
		t.Fatalf("unexpected error: %v", err)
	}

	materialDir := filepath.Join(home, ".iket", "certs", "contexts", "remote")
	for _, name := range []string{"ca.crt", "client.crt", "client.key"} {
		path := filepath.Join(materialDir, name)
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s to be cleaned up, stat err=%v", path, statErr)
		}
	}
	if _, statErr := os.Stat(materialDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected material dir to be cleaned up, stat err=%v", statErr)
	}
}
