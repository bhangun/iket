package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

var (
	errEnrollmentTokenSecretInvalid = errors.New("invalid enrollment token secret")
	errEnrollmentTokenExpired = errors.New("enrollment token expired")
	errEnrollmentTokenAlreadyUsed = errors.New("enrollment token already used")
)

func verifyEnrollmentTokenSecret(record enrollmentTokenRecord, secret string) bool {
	expected := []byte(record.TokenHash)
	actual := []byte(hashEnrollmentSecret(secret))
	return len(expected) == len(actual) && subtle.ConstantTimeCompare(expected, actual) == 1
}

// claimEnrollmentTokenAt atomically moves the token record from the active
// namespace to the consumed namespace. Rename is atomic within the token
// directory, so redemption and revocation have a well-defined winner even
// when separate gateway processes handle the requests.
func claimEnrollmentTokenAt(dir string, record enrollmentTokenRecord, secret string, now time.Time) error {
	if !validEnrollmentTokenID(record.ID) {
		return errEnrollmentTokenAlreadyUsed
	}
	if err := ensurePrivateSnapshotDir(dir); err != nil {
		return fmt.Errorf("secure enrollment token directory: %w", err)
	}
	if !verifyEnrollmentTokenSecret(record, secret) {
		return errEnrollmentTokenSecretInvalid
	}
	if !record.UsedAt.IsZero() {
		return errEnrollmentTokenAlreadyUsed
	}
	if !now.Before(record.ExpiresAt) {
		return errEnrollmentTokenExpired
	}

	activePath := filepath.Join(dir, record.ID+".json")
	usedPath := filepath.Join(dir, record.ID+".used.json")
	if err := secureSnapshotFile(usedPath); err == nil {
		return errEnrollmentTokenAlreadyUsed
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect consumed enrollment token: %w", err)
	}
	if err := secureSnapshotFile(activePath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("claim enrollment token: %w", errEnrollmentTokenAlreadyUsed)
		}
		return fmt.Errorf("secure active enrollment token: %w", err)
	}
	if err := os.Rename(activePath, usedPath); err != nil {
		if statErr := secureSnapshotFile(usedPath); statErr == nil {
			return errEnrollmentTokenAlreadyUsed
		}
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("claim enrollment token: %w", errEnrollmentTokenAlreadyUsed)
		}
		return fmt.Errorf("claim enrollment token: %w", err)
	}

	// Update the already-renamed record without O_CREATE. If revocation removes
	// the consumed file concurrently, this must not recreate it.
	record.UsedAt = now.UTC()
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return fmt.Errorf("encode consumed enrollment token: %w", err)
	}
	if err := secureSnapshotFile(usedPath); err != nil {
		return fmt.Errorf("secure consumed enrollment token: %w", err)
	}
	file, err := os.OpenFile(usedPath, os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("persist consumed enrollment token: %w", err)
	}
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("write consumed enrollment token: %w", writeErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync consumed enrollment token: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close consumed enrollment token: %w", closeErr)
	}
	return nil
}
