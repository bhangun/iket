//go:build unix

package api

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// withConfigAuditFileLock serializes audit-chain writers across Iket processes
// that share the same local filesystem and admin data directory.
func withConfigAuditFileLock(fn func() error) error {
	if err := os.MkdirAll(adminDataDir(), 0700); err != nil {
		return fmt.Errorf("create audit lock directory: %w", err)
	}
	path := filepath.Join(adminDataDir(), "configuration-audit.lock")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open configuration audit lock: %w", err)
	}
	defer file.Close()
	if err := file.Chmod(0600); err != nil {
		return fmt.Errorf("restrict configuration audit lock permissions: %w", err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire configuration audit lock: %w", err)
	}
	defer syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
	return fn()
}
