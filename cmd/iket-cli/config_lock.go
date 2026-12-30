package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// withCLIConfigLock serializes Iket CLI config read-modify-write transactions
// across processes. Every mutating CLI workflow must use this boundary.
func withCLIConfigLock(fn func() error) error {
	configPath, err := cliConfigLocation(true)
	if err != nil {
		return err
	}
	lockPath := configPath + ".lock"
	if info, statErr := os.Lstat(lockPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("CLI config lock %q must be a regular non-symlink file", lockPath)
		}
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("inspect CLI config lock: %w", statErr)
	}
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open CLI config lock: %w", err)
	}
	defer lockFile.Close()
	if err := lockFile.Chmod(0600); err != nil {
		return fmt.Errorf("restrict CLI config lock permissions: %w", err)
	}
	if err := lockCLIConfigFile(lockFile); err != nil {
		return fmt.Errorf("acquire CLI config lock: %w", err)
	}
	defer unlockCLIConfigFile(lockFile)
	return fn()
}

// updateCLIConfig performs a serialized read-modify-write transaction. Keep
// network calls and other slow work outside the callback.
func updateCLIConfig(update func(*CLIConfig) error) error {
	if update == nil {
		return fmt.Errorf("CLI config update function is required")
	}
	return withCLIConfigLock(func() error {
		cfg, err := loadCLIConfig()
		if err != nil {
			return err
		}
		if cfg.Contexts == nil {
			cfg.Contexts = make(map[string]Context)
		}
		if err := update(cfg); err != nil {
			return err
		}
		return saveCLIConfig(cfg)
	})
}

var _ = filepath.Separator
