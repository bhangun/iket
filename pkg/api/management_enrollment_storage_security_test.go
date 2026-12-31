package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestEnrollmentTokenIDValidationRejectsPathInput(t *testing.T) {
	for _, id := range []string{"", "../outside", "0123456789AB", "0123456789a", "0123456789abc", "0123456789g"} {
		if validEnrollmentTokenID(id) {
			t.Errorf("validEnrollmentTokenID(%q) = true, want false", id)
		}
	}
	if !validEnrollmentTokenID("0123456789ab") {
		t.Fatal("generated 12-character lowercase hex token ID was rejected")
	}
	if _, _, err := parseEnrollmentToken("../../outside.secret"); err == nil {
		t.Fatal("expected token parser to reject a path-like ID")
	}
}

func TestEnrollmentTokenStoreUsesPrivateAtomicRecords(t *testing.T) {
	withManagedCertificateTestDir(t)
	record := enrollmentTokenRecord{
		ID:        "0123456789ab",
		Name:      "test",
		TokenHash: hashEnrollmentSecret("secret"),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(time.Minute),
	}
	if err := saveEnrollmentTokenRecord(record); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(enrollmentTokensDir(), record.ID+".json")
	for target, want := range map[string]os.FileMode{
		enrollmentTokensDir(): 0700,
		path:                  0600,
	} {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", target, got, want)
		}
	}
	loaded, err := loadEnrollmentTokenRecord(record.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != record.ID {
		t.Fatalf("loaded ID = %q, want %q", loaded.ID, record.ID)
	}
}

func TestEnrollmentTokenStoreRejectsSymlinkRecords(t *testing.T) {
	withManagedCertificateTestDir(t)
	if err := ensurePrivateSnapshotDir(enrollmentTokensDir()); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.json")
	data, err := json.Marshal(enrollmentTokenRecord{
		ID:        "0123456789ab",
		TokenHash: hashEnrollmentSecret("secret"),
		ExpiresAt: time.Now().Add(time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, data, 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(enrollmentTokensDir(), "0123456789ab.json")
	if err := os.Symlink(outside, path); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	if _, err := loadEnrollmentTokenRecord("0123456789ab"); err == nil {
		t.Fatal("expected load to reject a symlink token record")
	}
	if _, err := listEnrollmentTokenRecords(); err != nil {
		t.Fatalf("listing should safely skip symlink entries: %v", err)
	}
	if err := deleteEnrollmentTokenRecord("../../outside"); err == nil {
		t.Fatal("expected delete to reject a path-like token ID")
	}
}

func TestEnrollmentTokenQuotaLockSerializesConcurrentWriters(t *testing.T) {
	withManagedCertificateTestDir(t)

	const (
		writers = 24
		limit   = 3
	)
	var wg sync.WaitGroup
	accepted := make(chan struct{}, writers)
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			err := withEnrollmentTokenStoreLock(enrollmentTokensDir(), func() error {
				records, err := listEnrollmentTokenRecords()
				if err != nil {
					return err
				}
				active := 0
				for _, record := range records {
					if isActiveEnrollmentToken(record, time.Now().UTC()) {
						active++
					}
				}
				if active >= limit {
					return nil
				}
				record := enrollmentTokenRecord{
					ID:        fmt.Sprintf("%012x", index+1),
					Name:      "concurrent-test",
					TokenHash: hashEnrollmentSecret("secret"),
					CreatedAt: time.Now().UTC(),
					ExpiresAt: time.Now().UTC().Add(time.Hour),
				}
				if err := saveEnrollmentTokenRecord(record); err != nil {
					return err
				}
				accepted <- struct{}{}
				return nil
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent quota operation failed: %v", err)
	}

	records, err := listEnrollmentTokenRecords()
	if err != nil {
		t.Fatal(err)
	}
	active := 0
	for _, record := range records {
		if isActiveEnrollmentToken(record, time.Now().UTC()) {
			active++
		}
	}
	if active != limit || len(accepted) != limit {
		t.Fatalf("active records = %d and accepted writers = %d, want both %d", active, len(accepted), limit)
	}
}

func TestEnrollmentTokenQuotaLockFailsClosedWhenHeld(t *testing.T) {
	dir := t.TempDir()
	if err := ensurePrivateSnapshotDir(dir); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(dir, ".quota.lock")
	if err := os.Mkdir(lockPath, 0700); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	operationCalled := false
	err := withEnrollmentTokenStoreLock(dir, func() error {
		operationCalled = true
		return nil
	})
	if err == nil {
		t.Fatal("expected held quota lock to fail closed")
	}
	if operationCalled {
		t.Fatal("operation ran while another quota lock was held")
	}
	if time.Since(started) < enrollmentTokenQuotaLockWait {
		t.Fatal("lock acquisition returned before the configured wait elapsed")
	}
}
