package api

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeEnrollmentClaimFixture(t *testing.T, dir string, record enrollmentTokenRecord) {
	t.Helper()
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, record.ID+".json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestClaimEnrollmentTokenIsSingleUseAcrossConcurrentCallers(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	record := enrollmentTokenRecord{
		ID:        "0123456789ab",
		TokenHash: hashEnrollmentSecret("one-time-secret"),
		ExpiresAt: now.Add(time.Minute),
	}
	writeEnrollmentClaimFixture(t, dir, record)

	var succeeded atomic.Int32
	var alreadyUsed atomic.Int32
	var unexpected atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := claimEnrollmentTokenAt(dir, record, "one-time-secret", now)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, errEnrollmentTokenAlreadyUsed):
				alreadyUsed.Add(1)
			default:
				unexpected.Add(1)
			}
		}()
	}
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly one successful claim, got %d", succeeded.Load())
	}
	if alreadyUsed.Load() != 63 {
		t.Fatalf("expected 63 already-used responses, got %d", alreadyUsed.Load())
	}
	if unexpected.Load() != 0 {
		t.Fatalf("unexpected claim failures: %d", unexpected.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, record.ID+".used.json")); err != nil {
		t.Fatalf("expected consumed record after atomic rename: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, record.ID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active token record must no longer exist, stat error: %v", err)
	}
}

func TestClaimEnrollmentTokenRejectsInvalidAndExpiredSecrets(t *testing.T) {
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	record := enrollmentTokenRecord{
		ID:        "0123456789ab",
		TokenHash: hashEnrollmentSecret("expected-secret"),
		ExpiresAt: now.Add(time.Minute),
	}
	dir := t.TempDir()
	writeEnrollmentClaimFixture(t, dir, record)

	if err := claimEnrollmentTokenAt(dir, record, "wrong-secret", now); !errors.Is(err, errEnrollmentTokenSecretInvalid) {
		t.Fatalf("expected invalid-secret error, got %v", err)
	}
	if err := claimEnrollmentTokenAt(dir, record, "expected-secret", now.Add(2*time.Minute)); !errors.Is(err, errEnrollmentTokenExpired) {
		t.Fatalf("expected expired-token error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, record.ID+".used.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid attempts must not consume the token, stat error: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, record.ID+".json")); err != nil {
		t.Fatalf("invalid attempts must preserve active token record: %v", err)
	}
}

func TestClaimEnrollmentTokenFailsClosedWhenTokenWasRevoked(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 11, 1, 0, 0, 0, time.UTC)
	record := enrollmentTokenRecord{
		ID:        "0123456789ab",
		TokenHash: hashEnrollmentSecret("one-time-secret"),
		ExpiresAt: now.Add(time.Minute),
	}
	writeEnrollmentClaimFixture(t, dir, record)
	if err := os.Remove(filepath.Join(dir, record.ID+".json")); err != nil {
		t.Fatal(err)
	}

	if err := claimEnrollmentTokenAt(dir, record, "one-time-secret", now); !errors.Is(err, errEnrollmentTokenAlreadyUsed) {
		t.Fatalf("expected revoked/missing token to fail closed, got %v", err)
	}
}
