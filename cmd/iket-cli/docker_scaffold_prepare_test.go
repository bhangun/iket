package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareServerScaffoldCreatesDirectories(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(filepath.Join(root, "deployment"), "iket-docker.service")
	if err := prepareServerScaffold(layout, "docker", true, true, false); err != nil {
		t.Fatalf("prepareServerScaffold returned error: %v", err)
	}
	for _, dir := range []string{layout.rootDir, layout.configDir, layout.certsDir, layout.logsDir} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("expected directory %q to exist: %v", dir, err)
		}
		if !info.IsDir() {
			t.Fatalf("expected %q to be a directory", dir)
		}
	}
}

func TestPrepareServerScaffoldRejectsExistingRequiredFile(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	if err := os.MkdirAll(layout.configDir, 0755); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	if err := os.WriteFile(layout.configPath, []byte("existing"), 0644); err != nil {
		t.Fatalf("create existing config: %v", err)
	}
	err := prepareServerScaffold(layout, "docker", false, false, false)
	if err == nil {
		t.Fatal("expected existing config to be rejected")
	}
	if !strings.Contains(err.Error(), layout.configPath) {
		t.Fatalf("expected error to identify existing path %q, got %q", layout.configPath, err)
	}
}

func TestPrepareServerScaffoldForceAllowsExistingFiles(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	if err := os.MkdirAll(layout.configDir, 0755); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	if err := os.WriteFile(layout.configPath, []byte("existing"), 0644); err != nil {
		t.Fatalf("create existing config: %v", err)
	}
	if err := prepareServerScaffold(layout, "docker", false, false, true); err != nil {
		t.Fatalf("--force should allow existing files, got: %v", err)
	}
}

func TestPrepareServerScaffoldChecksModeSpecificFiles(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket-docker.service")
	if err := os.MkdirAll(layout.rootDir, 0755); err != nil {
		t.Fatalf("create root directory: %v", err)
	}
	if err := os.WriteFile(layout.composePath, []byte("existing"), 0644); err != nil {
		t.Fatalf("create compose file: %v", err)
	}
	if err := prepareServerScaffold(layout, "host", false, false, false); err != nil {
		t.Fatalf("host mode should not check Docker compose file: %v", err)
	}
	if err := prepareServerScaffold(layout, "docker", false, false, false); err == nil {
		t.Fatal("Docker mode should reject an existing compose file")
	}
}

func TestPrepareServerScaffoldRejectsSymlinkedManagedDirectories(t *testing.T) {
	for _, name := range []string{"root", "config", "certs", "logs"} {
		t.Run(name, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "deployment")
			layout := newServerScaffoldLayout(root, "iket.service")
			target := filepath.Join(parent, "outside")
			if err := os.Mkdir(target, 0755); err != nil {
				t.Fatalf("create outside target: %v", err)
			}
			var link string
			switch name {
			case "root":
				link = root
			case "config":
				if err := os.Mkdir(root, 0750); err != nil { t.Fatalf("create root: %v", err) }
				link = layout.configDir
			case "certs":
				if err := os.Mkdir(root, 0750); err != nil { t.Fatalf("create root: %v", err) }
				link = layout.certsDir
			case "logs":
				if err := os.Mkdir(root, 0750); err != nil { t.Fatalf("create root: %v", err) }
				link = layout.logsDir
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatalf("create %s symlink: %v", name, err)
			}
			err := prepareServerScaffold(layout, "docker", true, true, true)
			if err == nil || !strings.Contains(err.Error(), "symlink") {
				t.Fatalf("expected symlinked %s directory to be rejected, got %v", name, err)
			}
			info, statErr := os.Stat(target)
			if statErr != nil { t.Fatalf("stat outside target: %v", statErr) }
			if got := info.Mode().Perm(); got != 0755 {
				t.Fatalf("outside target permissions changed: got %04o", got)
			}
			if _, statErr := os.Stat(filepath.Join(target, "config.yaml")); !os.IsNotExist(statErr) {
				t.Fatalf("unexpected scaffold file written outside root: %v", statErr)
			}
		})
	}
}

func TestPrepareServerScaffoldTreatsDanglingSymlinkAsExisting(t *testing.T) {
	root := t.TempDir()
	layout := newServerScaffoldLayout(root, "iket.service")
	if err := os.Mkdir(layout.configDir, 0700); err != nil {
		t.Fatalf("create config directory: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "missing"), layout.configPath); err != nil {
		t.Fatalf("create dangling symlink: %v", err)
	}
	err := prepareServerScaffold(layout, "host", false, false, false)
	if err == nil || !strings.Contains(err.Error(), layout.configPath) {
		t.Fatalf("expected dangling symlink to be treated as existing, got %v", err)
	}
}

func TestPrepareServerScaffoldRejectsDanglingRootSymlinkWithoutCreatingTarget(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "deployment")
	target := filepath.Join(parent, "outside")
	if err := os.Symlink(target, root); err != nil {
		t.Fatalf("create dangling root symlink: %v", err)
	}

	layout := newServerScaffoldLayout(root, "iket.service")
	err := prepareServerScaffold(layout, "docker", true, false, true)
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected dangling root symlink to be rejected, got %v", err)
	}
	if _, statErr := os.Lstat(target); !os.IsNotExist(statErr) {
		t.Fatalf("dangling symlink target unexpectedly created: %v", statErr)
	}
}
