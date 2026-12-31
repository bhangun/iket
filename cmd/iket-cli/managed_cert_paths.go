package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// ensureManagedCertDirectory creates the managed certificate path one
// component at a time and rejects symlinks at every component below the
// user's home directory. MkdirAll alone is insufficient because it follows
// symlinked parents.
func ensureManagedCertDirectory(baseDir string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve absolute home directory: %w", err)
	}
	baseDir, err = filepath.Abs(baseDir)
	if err != nil {
		return fmt.Errorf("resolve managed certificate directory: %w", err)
	}
	rel, err := filepath.Rel(home, baseDir)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || len(rel) >= 3 && rel[:3] == ".."+string(os.PathSeparator) {
		return fmt.Errorf("managed certificate directory %q is outside the home directory", baseDir)
	}

	current := home
	for _, component := range splitManagedPath(rel) {
		current = filepath.Join(current, component)
		info, statErr := os.Lstat(current)
		if os.IsNotExist(statErr) {
			if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
				return fmt.Errorf("create managed certificate directory %s: %w", current, err)
			}
			info, statErr = os.Lstat(current)
		}
		if statErr != nil {
			return fmt.Errorf("inspect managed certificate directory %s: %w", current, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("managed certificate path %s is not a real directory", current)
		}
		if err := os.Chmod(current, 0700); err != nil {
			return fmt.Errorf("restrict managed certificate directory %s: %w", current, err)
		}
	}
	return nil
}

func splitManagedPath(path string) []string {
	parts := []string{}
	for path != "." && path != "" {
		dir, file := filepath.Split(path)
		if file != "" {
			parts = append([]string{file}, parts...)
		}
		path = filepath.Clean(dir)
	}
	return parts
}


// validateManagedCertDirectory verifies that an existing managed certificate
// directory and every parent below the trusted home directory are real
// directories. Unlike ensureManagedCertDirectory, it never creates or chmods
// paths, so read-only inventory and rollback checks remain non-mutating.
func validateManagedCertDirectory(baseDir string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home directory: %w", err)
	}
	home, err = filepath.Abs(home)
	if err != nil {
		return fmt.Errorf("resolve absolute home directory: %w", err)
	}
	baseDir, err = filepath.Abs(baseDir)
	if err != nil {
		return fmt.Errorf("resolve managed certificate directory: %w", err)
	}
	rel, err := filepath.Rel(home, baseDir)
	if err != nil || rel == "." || rel == ".." || filepath.IsAbs(rel) || len(rel) >= 3 && rel[:3] == ".."+string(os.PathSeparator) {
		return fmt.Errorf("managed certificate directory %q is outside the home directory", baseDir)
	}

	current := home
	for _, component := range splitManagedPath(rel) {
		current = filepath.Join(current, component)
		info, statErr := os.Lstat(current)
		if statErr != nil {
			return fmt.Errorf("inspect managed certificate directory %s: %w", current, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("managed certificate path %s is not a real directory", current)
		}
	}
	return nil
}
