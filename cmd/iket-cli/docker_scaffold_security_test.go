package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveScaffoldAdminPasswordRequiresStrongSecret(t *testing.T) {
	t.Setenv("IKET_ADMIN_PASSWORD", "")
	if _, err := resolveScaffoldAdminPassword("", false); err == nil {
		t.Fatal("expected missing password to be rejected")
	}
	if _, err := resolveScaffoldAdminPassword("short", true); err == nil {
		t.Fatal("expected short password to be rejected")
	}
	if _, err := resolveScaffoldAdminPassword("change-this-password", true); err == nil {
		t.Fatal("expected the legacy insecure default to be rejected")
	}
	if _, err := resolveScaffoldAdminPassword("123456789012345\n", true); err == nil {
		t.Fatal("expected control characters to be rejected")
	}
}

func TestResolveScaffoldAdminPasswordUsesEnvironmentAndExplicitFlag(t *testing.T) {
	t.Setenv("IKET_ADMIN_PASSWORD", "environment-secret-123")
	got, err := resolveScaffoldAdminPassword("", false)
	if err != nil {
		t.Fatalf("resolve environment password: %v", err)
	}
	if got != "environment-secret-123" {
		t.Fatalf("expected environment password, got %q", got)
	}

	got, err = resolveScaffoldAdminPassword("explicit-flag-secret-123", true)
	if err != nil {
		t.Fatalf("resolve explicit password: %v", err)
	}
	if got != "explicit-flag-secret-123" {
		t.Fatalf("expected explicit flag to take precedence, got %q", got)
	}
}

func TestQuoteScaffoldYAMLStringEscapesSingleQuotes(t *testing.T) {
	got, err := quoteScaffoldYAMLString("a: b # c 'quoted'")
	if err != nil {
		t.Fatalf("quote YAML scalar: %v", err)
	}
	if got != "'a: b # c ''quoted'''" {
		t.Fatalf("unexpected YAML scalar: %s", got)
	}
	if _, err := quoteScaffoldYAMLString("line\nbreak"); err == nil {
		t.Fatal("expected control character to be rejected")
	}
}

func TestGenerateScaffoldSecret(t *testing.T) {
	first, err := generateScaffoldSecret()
	if err != nil {
		t.Fatalf("generate first secret: %v", err)
	}
	second, err := generateScaffoldSecret()
	if err != nil {
		t.Fatalf("generate second secret: %v", err)
	}
	if len(first) < 32 || first == second {
		t.Fatal("expected independent, high-entropy secrets")
	}
}

func TestWriteScaffoldSecretFileEnforcesPrivatePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte("old"), 0644); err != nil {
		t.Fatalf("create existing file: %v", err)
	}
	if err := writeScaffoldSecretFile(path, []byte("new-secret")); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat secret file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("expected mode 0600, got %04o", got)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read secret file: %v", err)
	}
	if string(content) != "new-secret" {
		t.Fatalf("unexpected secret file contents: %q", content)
	}
}

func TestDockerScaffoldProtectsCredentialsAndRequiresDatabaseSecret(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	if err := prepareServerScaffold(layout, "docker", true, false, false); err != nil {
		t.Fatalf("prepare scaffold: %v", err)
	}
	if err := writeDockerScaffold(layout, serverScaffoldOptions{
		imageName:        "iket:test",
		adminPassword:    "admin-password-with-16-plus",
		databasePassword: "random-db-secret",
		httpPort:         "7100",
		httpsPort:        "8443",
		enrollmentPort:   "9443",
		timezone:         "UTC",
		currentUID:       "1000",
		currentGID:       "1000",
		withEnv:          true,
	}); err != nil {
		t.Fatalf("write Docker scaffold: %v", err)
	}

	for _, path := range []string{layout.configPath, layout.envPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Errorf("expected %s mode 0600, got %04o", path, got)
		}
	}
	config, err := os.ReadFile(layout.configPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if !strings.Contains(string(config), "admin: 'admin-password-with-16-plus'") {
		t.Fatal("generated config does not contain a safely quoted admin credential")
	}
	env, err := os.ReadFile(layout.envPath)
	if err != nil {
		t.Fatalf("read generated env: %v", err)
	}
	if !strings.Contains(string(env), "IKET_DB_PASSWORD=random-db-secret") {
		t.Fatalf("generated environment does not contain the generated database credential: %q", string(env))
	}
	compose, err := os.ReadFile(layout.composePath)
	if err != nil {
		t.Fatalf("read generated compose: %v", err)
	}
	if strings.Contains(string(compose), "IKET_DB_PASSWORD:-iket") || !strings.Contains(string(compose), "IKET_DB_PASSWORD:?") {
		t.Fatal("Compose template must not fall back to the predictable database password")
	}
}

func TestPrepareServerScaffoldTightensExistingSecretDirectories(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	for _, dir := range []string{layout.configDir, layout.certsDir} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatalf("create %s: %v", dir, err)
		}
	}
	if err := prepareServerScaffold(layout, "docker", false, false, false); err != nil {
		t.Fatalf("prepare scaffold: %v", err)
	}
	for _, dir := range []string{layout.configDir, layout.certsDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if got := info.Mode().Perm(); got != 0700 {
			t.Errorf("expected %s mode 0700, got %04o", dir, got)
		}
	}
}

func TestHostScaffoldProtectsCredentialsAndRequiresDatabaseURL(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket.service")
	if err := prepareServerScaffold(layout, "host", true, false, false); err != nil {
		t.Fatalf("prepare scaffold: %v", err)
	}
	if err := writeHostScaffold(layout, serverScaffoldOptions{
		adminPassword:  "admin-password-with-16-plus",
		httpPort:       "7100",
		httpsPort:      "8443",
		enrollmentPort: "9443",
		timezone:       "UTC",
		withEnv:        true,
	}); err != nil {
		t.Fatalf("write host scaffold: %v", err)
	}
	for _, path := range []string{layout.configPath, layout.envPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != 0600 {
			t.Errorf("expected %s mode 0600, got %04o", path, got)
		}
	}
	config, err := os.ReadFile(layout.configPath)
	if err != nil {
		t.Fatalf("read host config: %v", err)
	}
	if strings.Contains(string(config), "iket:iket@") || !strings.Contains(string(config), `postgres_url: "${IKET_POSTGRES_URL}"`) {
		t.Fatal("host config must not contain predictable database credentials and must require IKET_POSTGRES_URL")
	}
	env, err := os.ReadFile(layout.envPath)
	if err != nil {
		t.Fatalf("read host environment: %v", err)
	}
	if !strings.Contains(string(env), "IKET_POSTGRES_URL=\n") {
		t.Fatal("host environment must require an operator-provided database URL")
	}
}
