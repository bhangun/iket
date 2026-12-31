//go:build unix

package auditarchive

import (
	"os"
	"path/filepath"
	"syscall"
)

func withArchiveCheckpointLock(path string, fn func() error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil { return err }
	info, err := os.Stat(dir)
	if err != nil { return err }
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 { return os.ErrPermission }
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil { return err }
	defer lock.Close()
	if err := lock.Chmod(0600); err != nil { return err }
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil { return err }
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return fn()
}
