package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStageManagedContextCertsRejectsSymlinkedParentComponents(t *testing.T) {
	for _, component := range []string{".iket", filepath.Join(".iket", "certs"), filepath.Join(".iket", "certs", "contexts")} {
		t.Run(component, func(t *testing.T) {
			home := t.TempDir()
			outside := t.TempDir()
			t.Setenv("HOME", home)

			parts := filepath.SplitList(component)
			_ = parts
			parent := home
			for _, part := range splitManagedPath(component) {
				target := filepath.Join(parent, part)
				if err := os.Symlink(outside, target); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
				break
			}

			now := time.Now()
			ca, cert, key := makeTestCAAndClient(t, now, now.AddDate(0, 3, 0))
			_, err := stageManagedContextCerts("prod", readTestPEM(t, ca), readTestPEM(t, cert), readTestPEM(t, key))
			if err == nil {
				t.Fatal("expected symlinked managed certificate parent to be rejected")
			}
			entries, readErr := os.ReadDir(outside)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("certificate data escaped through symlink: %v", entries)
			}
		})
	}
}

func TestEnsureManagedCertDirectoryRejectsPathOutsideHome(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	t.Setenv("HOME", home)
	if err := ensureManagedCertDirectory(filepath.Join(outside, "certs")); err == nil {
		t.Fatal("expected managed certificate path outside home to be rejected")
	}
}
