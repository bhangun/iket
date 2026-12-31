package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderDockerScaffoldIncludesOptionalFilesAndSecretMetadata(t *testing.T) {
	layout := newServerScaffoldLayout(filepath.Join(t.TempDir(), "docker"), "iket-docker.service")
	options := serverScaffoldOptions{
		imageName: "iket:test",
		adminPassword: "admin-secret",
		databasePassword: "database-secret",
		httpPort: "7100",
		httpsPort: "8443",
		enrollmentPort: "9443",
		timezone: "UTC",
		currentUID: "1000",
		currentGID: "1000",
		withEnv: true,
		withSystemd: true,
	}
	files, err := renderDockerScaffold(layout, options)
	if err != nil {
		t.Fatalf("render Docker scaffold: %v", err)
	}
	if len(files) != 5 {
		t.Fatalf("expected 5 rendered files, got %d", len(files))
	}
	if files[0].path != layout.composePath || files[1].path != layout.configPath || files[2].path != layout.servicesPath || files[3].path != layout.envPath || files[4].path != layout.systemdPath {
		t.Fatalf("unexpected rendered file order or paths: %#v", files)
	}
	if !files[1].secret || !files[3].secret || files[0].secret || files[2].secret || files[4].secret {
		t.Fatalf("unexpected secret-file metadata: %#v", files)
	}
	if !strings.Contains(string(files[0].content), "iket:test") || !strings.Contains(string(files[3].content), "database-secret") {
		t.Fatal("rendered Docker files do not contain expected configured values")
	}
}

func TestRenderHostScaffoldOmitsOptionalFilesWhenDisabled(t *testing.T) {
	layout := newServerScaffoldLayout(filepath.Join(t.TempDir(), "host"), "iket-host.service")
	options := serverScaffoldOptions{
		adminPassword: "admin-secret",
		httpPort: "7100",
		httpsPort: "8443",
		enrollmentPort: "9443",
		timezone: "UTC",
	}
	files, err := renderHostScaffold(layout, options)
	if err != nil {
		t.Fatalf("render host scaffold: %v", err)
	}
	if len(files) != 2 {
		t.Fatalf("expected only config and services files, got %d", len(files))
	}
	if files[0].path != layout.configPath || !files[0].secret || files[1].path != layout.servicesPath || files[1].secret {
		t.Fatalf("unexpected host rendered files: %#v", files)
	}
	if !strings.Contains(string(files[0].content), filepath.Join(layout.certsDir, "server.crt")) {
		t.Fatal("host config does not contain the resolved certificate path")
	}
}

func TestRenderScaffoldRejectsInvalidAdminPasswordEncoding(t *testing.T) {
	layout := newServerScaffoldLayout(t.TempDir(), "iket.service")
	options := serverScaffoldOptions{adminPassword: "invalid\npassword"}
	if _, err := renderDockerScaffold(layout, options); err == nil {
		t.Fatal("expected Docker rendering to reject invalid admin password")
	}
	if _, err := renderHostScaffold(layout, options); err == nil {
		t.Fatal("expected host rendering to reject invalid admin password")
	}
}

func TestWriteRenderedScaffoldFilesUsesExpectedPermissions(t *testing.T) {
	root := t.TempDir()
	ordinaryPath := filepath.Join(root, "services.yaml")
	secretPath := filepath.Join(root, "config.yaml")

	files := []renderedScaffoldFile{
		{path: ordinaryPath, content: []byte("services: []\n")},
		{path: secretPath, content: []byte("admin: secret\n"), secret: true},
	}
	if err := writeRenderedScaffoldFiles(files); err != nil {
		t.Fatalf("write rendered scaffold files: %v", err)
	}

	for _, test := range []struct {
		path string
		want os.FileMode
	}{
		{path: ordinaryPath, want: 0644},
		{path: secretPath, want: 0600},
	} {
		info, err := os.Stat(test.path)
		if err != nil {
			t.Fatalf("stat %s: %v", test.path, err)
		}
		if got := info.Mode().Perm(); got != test.want {
			t.Errorf("expected %s mode %04o, got %04o", test.path, test.want, got)
		}
	}
}

func TestWriteRenderedScaffoldFilesResetsOverwrittenOrdinaryFilePermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "services.yaml")
	if err := os.WriteFile(path, []byte("old content"), 0600); err != nil {
		t.Fatalf("create existing file: %v", err)
	}

	if err := writeRenderedScaffoldFiles([]renderedScaffoldFile{{
		path: path,
		content: []byte("services: []\n"),
	}}); err != nil {
		t.Fatalf("overwrite rendered scaffold file: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat overwritten file: %v", err)
	}
	if got := info.Mode().Perm(); got != 0644 {
		t.Fatalf("expected overwritten ordinary file mode 0644, got %04o", got)
	}
}


func TestWriteRenderedScaffoldFilesRejectsSymlinkDestinations(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "outside.yaml")
	link := filepath.Join(root, "services.yaml")
	if err := os.WriteFile(target, []byte("keep me"), 0644); err != nil {
		t.Fatalf("create symlink target: %v", err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create destination symlink: %v", err)
	}

	err := writeRenderedScaffoldFiles([]renderedScaffoldFile{{path: link, content: []byte("services: []\\n")}})
	if err == nil || !strings.Contains(err.Error(), "destination is a symlink") {
		t.Fatalf("expected symlink destination to be rejected, got %v", err)
	}
	content, readErr := os.ReadFile(target)
	if readErr != nil {
		t.Fatalf("read symlink target: %v", readErr)
	}
	if string(content) != "keep me" {
		t.Fatalf("symlink target was modified: %q", content)
	}
}

func TestWriteRenderedScaffoldFilesRejectsDanglingSymlinkDestinations(t *testing.T) {
	root := t.TempDir()
	link := filepath.Join(root, "config.yaml")
	target := filepath.Join(root, "missing", "secret")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("create dangling destination symlink: %v", err)
	}

	err := writeRenderedScaffoldFiles([]renderedScaffoldFile{{path: link, content: []byte("admin: secret\\n"), secret: true}})
	if err == nil || !strings.Contains(err.Error(), "destination is a symlink") {
		t.Fatalf("expected dangling symlink destination to be rejected, got %v", err)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("dangling symlink target unexpectedly created: %v", statErr)
	}
}

func TestWriteRenderedScaffoldFilesStopsAfterWriteFailure(t *testing.T) {
	root := t.TempDir()
	blockedPath := filepath.Join(root, "missing", "config.yaml")
	laterPath := filepath.Join(root, "later.yaml")

	err := writeRenderedScaffoldFiles([]renderedScaffoldFile{
		{path: blockedPath, content: []byte("first")},
		{path: laterPath, content: []byte("second")},
	})
	if err == nil {
		t.Fatal("expected a write error for a path with a missing parent directory")
	}
	if _, statErr := os.Stat(laterPath); !os.IsNotExist(statErr) {
		t.Fatalf("writer continued after the first error; later file stat error = %v", statErr)
	}
}

func TestWriteRenderedScaffoldFilesDoesNotTruncateExistingFileOnPublishFailure(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "services.yaml")
	if err := os.Mkdir(path, 0755); err != nil {
		t.Fatalf("create directory at destination: %v", err)
	}
	if err := os.WriteFile(filepath.Join(path, "keep"), []byte("preserve"), 0644); err != nil {
		t.Fatalf("create preserved file: %v", err)
	}

	err := writeRenderedScaffoldFiles([]renderedScaffoldFile{{path: path, content: []byte("replacement")}})
	if err == nil {
		t.Fatal("expected publishing over a directory to fail")
	}
	content, readErr := os.ReadFile(filepath.Join(path, "keep"))
	if readErr != nil {
		t.Fatalf("read preserved file: %v", readErr)
	}
	if string(content) != "preserve" {
		t.Fatalf("existing destination contents changed: %q", content)
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil {
		t.Fatalf("read scaffold directory: %v", readErr)
	}
	if len(entries) != 1 || entries[0].Name() != "services.yaml" {
		t.Fatalf("temporary scaffold file was not cleaned up: %#v", entries)
	}
}
