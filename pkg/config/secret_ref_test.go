package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveSecretRefSupportsEnvFileLiteralAndRaw(t *testing.T) {
	t.Setenv("IKET_TEST_SECRET_REF", "from-env")

	tmpDir := t.TempDir()
	secretPath := filepath.Join(tmpDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("from-file\n"), 0o600); err != nil {
		t.Fatalf("failed to write temp secret file: %v", err)
	}

	cases := []struct {
		name string
		ref  string
		want string
	}{
		{name: "env", ref: "env:IKET_TEST_SECRET_REF", want: "from-env"},
		{name: "file", ref: "file:" + secretPath, want: "from-file"},
		{name: "literal", ref: "literal:from-literal", want: "from-literal"},
		{name: "raw", ref: "plain-secret", want: "plain-secret"},
		{name: "empty", ref: "", want: ""},
	}

	for _, tc := range cases {
		got, err := ResolveSecretRef(tc.ref)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("%s: expected %q, got %q", tc.name, tc.want, got)
		}
	}
}

func TestResolveSecretRefRejectsInvalidSources(t *testing.T) {
	tmpDir := t.TempDir()
	emptyPath := filepath.Join(tmpDir, "empty.txt")
	if err := os.WriteFile(emptyPath, []byte("   \n"), 0o600); err != nil {
		t.Fatalf("failed to write temp empty secret file: %v", err)
	}

	cases := []string{
		"env:",
		"env:IKET_TEST_MISSING_SECRET",
		"file:",
		"file:" + filepath.Join(tmpDir, "missing.txt"),
		"file:" + emptyPath,
		"literal:",
	}

	for _, ref := range cases {
		if _, err := ResolveSecretRef(ref); err == nil {
			t.Fatalf("expected error for ref %q", ref)
		}
	}
}
