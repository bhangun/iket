package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bhangun/iket/pkg/config"
)

type backupRestoreTestGateway struct {
	updated bool
}

func (g *backupRestoreTestGateway) UpdateConfig(_ *config.Config) error {
	g.updated = true
	return nil
}

func TestListConfigBackupsHardensLegacySnapshotPermissions(t *testing.T) {
	originalDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalDir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	if err := os.MkdirAll(backupsDir(), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backupsDir(), 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(backupsDir(), "backup-20261220-101010.json")
	if err := os.WriteFile(path, []byte("{}"), 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := listConfigBackups(); err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(backupsDir())
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0700 {
		t.Errorf("backup directory permissions = %04o, want 0700", got)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fileInfo.Mode().Perm(); got != 0600 {
		t.Errorf("legacy backup permissions = %04o, want 0600", got)
	}
}

func TestRestoreConfigBackupRejectsSymlink(t *testing.T) {
	originalDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(originalDir); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})

	if err := os.MkdirAll(backupsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	if err := os.WriteFile(outside, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	id := "backup-20261220-101010"
	if err := os.Symlink(outside, filepath.Join(backupsDir(), id+".json")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	gw := &backupRestoreTestGateway{}
	if err := restoreConfigBackup(gw, id); err == nil {
		t.Fatal("expected restore to reject a symlink backup")
	}
	if gw.updated {
		t.Fatal("gateway configuration was updated from a symlink backup")
	}
}
