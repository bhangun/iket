package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// writeScaffoldFileAtomic publishes one rendered file by renaming a fully
// written temporary file from the destination directory. This prevents readers
// from observing a truncated file if writing fails partway through.
func writeScaffoldFileAtomic(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".iket-scaffold-*")
	if err != nil {
		return fmt.Errorf("create temporary scaffold file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set scaffold file permissions for %s: %w", path, err)
	}
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary scaffold file for %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary scaffold file for %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary scaffold file for %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("publish scaffold file %s: %w", path, err)
	}
	return nil
}
