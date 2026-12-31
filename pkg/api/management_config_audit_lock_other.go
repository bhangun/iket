//go:build !unix

package api

// withConfigAuditFileLock is a portability fallback. On non-Unix platforms
// the package-level mutex still serializes goroutines in this process, but
// cross-process serialization is not guaranteed.
func withConfigAuditFileLock(fn func() error) error { return fn() }
