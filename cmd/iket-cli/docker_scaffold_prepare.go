package main

import (
	"fmt"
	"os"
)

func prepareServerScaffold(layout serverScaffoldLayout, mode string, withEnv, withSystemd, forceOverwrite bool) error {
	if _, err := os.Lstat(layout.rootDir); err == nil {
		if err := validateScaffoldDirectory(layout.rootDir); err != nil {
			return fmt.Errorf("validate scaffold root: %w", err)
		}
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(layout.rootDir, 0750); err != nil {
			return fmt.Errorf("create scaffold root: %w", err)
		}
		if err := validateScaffoldDirectory(layout.rootDir); err != nil {
			return fmt.Errorf("validate scaffold root: %w", err)
		}
	} else {
		return fmt.Errorf("inspect scaffold root: %w", err)
	}

	for _, dir := range []struct {
		path string
		mode os.FileMode
	}{
		{path: layout.configDir, mode: 0700},
		{path: layout.certsDir, mode: 0700},
		{path: layout.logsDir, mode: 0750},
	} {
		if err := ensureScaffoldDirectory(dir.path, dir.mode); err != nil {
			return err
		}
	}
	if err := os.Chmod(layout.configDir, 0700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	if err := os.Chmod(layout.certsDir, 0700); err != nil {
		return fmt.Errorf("secure certificates directory: %w", err)
	}

	if forceOverwrite {
		return nil
	}

	paths := []string{layout.configPath, layout.servicesPath}
	if mode == "docker" {
		paths = append(paths, layout.composePath)
	}
	if withEnv {
		paths = append(paths, layout.envPath)
	}
	if withSystemd {
		paths = append(paths, layout.systemdPath)
	}
	for _, path := range paths {
		_, err := os.Lstat(path)
		if err == nil {
			return fmt.Errorf("%s already exists; re-run with --force to overwrite", path)
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("inspect scaffold path %s: %w", path, err)
		}
	}
	return nil
}

func ensureScaffoldDirectory(path string, mode os.FileMode) error {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		if err := os.Mkdir(path, mode); err != nil {
			return fmt.Errorf("create scaffold directory %s: %w", path, err)
		}
	} else if err != nil {
		return fmt.Errorf("inspect scaffold directory %s: %w", path, err)
	}
	if err := validateScaffoldDirectory(path); err != nil {
		return fmt.Errorf("validate scaffold directory %s: %w", path, err)
	}
	return nil
}

func validateScaffoldDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("directory is a symlink")
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory")
	}
	return nil
}
