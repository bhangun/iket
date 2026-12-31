package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func cliConfigLocation(createDir bool) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	configDir := filepath.Join(home, ".iket")
	if createDir {
		if err := os.MkdirAll(configDir, 0700); err != nil {
			return "", fmt.Errorf("create CLI config directory: %w", err)
		}
	}
	info, err := os.Lstat(configDir)
	if os.IsNotExist(err) && !createDir {
		return filepath.Join(configDir, "cli-config.yaml"), nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect CLI config directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("CLI config path %q is not a real directory", configDir)
	}
	if createDir {
		if err := os.Chmod(configDir, 0700); err != nil {
			return "", fmt.Errorf("restrict CLI config directory permissions: %w", err)
		}
	}
	return filepath.Join(configDir, "cli-config.yaml"), nil
}

func validateCLIConfigFile(configPath string) error {
	info, err := os.Lstat(configPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect CLI config file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("CLI config file %q must be a regular non-symlink file", configPath)
	}
	return nil
}

// writeCLIConfigAtomically publishes a complete config using a same-directory
// temporary file and rename. The directory sync makes the rename durable on
// filesystems that support directory fsync.
func writeCLIConfigAtomically(configPath string, data []byte) (retErr error) {
	if err := validateCLIConfigFile(configPath); err != nil {
		return err
	}
	dir := filepath.Dir(configPath)
	temp, err := os.CreateTemp(dir, ".cli-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary CLI config: %w", err)
	}
	tempPath := temp.Name()
	defer func() {
		_ = os.Remove(tempPath)
	}()

	if err := temp.Chmod(0600); err != nil {
		_ = temp.Close()
		return fmt.Errorf("restrict temporary CLI config permissions: %w", err)
	}
	if _, err := temp.Write(data); err != nil {
		_ = temp.Close()
		return fmt.Errorf("write temporary CLI config: %w", err)
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return fmt.Errorf("sync temporary CLI config: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("close temporary CLI config: %w", err)
	}
	if err := os.Rename(tempPath, configPath); err != nil {
		return fmt.Errorf("publish CLI config: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open CLI config directory for sync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("sync CLI config directory: %w", err)
	}
	return nil
}
