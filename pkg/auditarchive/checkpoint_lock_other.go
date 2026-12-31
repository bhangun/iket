//go:build !unix

package auditarchive

import (
	"os"
	"path/filepath"
	"sync"
)

var archiveCheckpointProcessLock sync.Mutex

func withArchiveCheckpointLock(path string, fn func() error) error {
	archiveCheckpointProcessLock.Lock()
	defer archiveCheckpointProcessLock.Unlock()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil { return err }
	info, err := os.Stat(dir)
	if err != nil { return err }
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 { return os.ErrPermission }
	return fn()
}
