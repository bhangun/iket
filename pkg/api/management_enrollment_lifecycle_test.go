package api

import (
	"testing"
	"time"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestIsActiveEnrollmentTokenBoundaries(t *testing.T) {
	now := time.Date(2026, time.June, 4, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name   string
		record enrollmentTokenRecord
		want   bool
	}{
		{
			name: "unused future token is active",
			record: enrollmentTokenRecord{
				ExpiresAt: now.Add(time.Nanosecond),
			},
			want: true,
		},
		{
			name: "token expiring now is inactive",
			record: enrollmentTokenRecord{
				ExpiresAt: now,
			},
		},
		{
			name: "expired token is inactive",
			record: enrollmentTokenRecord{
				ExpiresAt: now.Add(-time.Nanosecond),
			},
		},
		{
			name: "used future token is inactive",
			record: enrollmentTokenRecord{
				UsedAt:    now.Add(-time.Second),
				ExpiresAt: now.Add(time.Hour),
			},
		},
		{
			name: "missing expiry is inactive",
			record: enrollmentTokenRecord{
				ExpiresAt: time.Time{},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isActiveEnrollmentToken(tt.record, now); got != tt.want {
				t.Fatalf("expected active=%v, got %v", tt.want, got)
			}
		})
	}
}

func TestValidateEnrollmentTokenRedeemableExpiryBoundary(t *testing.T) {
	now := time.Date(2026, time.June, 4, 12, 0, 0, 0, time.UTC)
	valid := enrollmentTokenRecord{
		TokenHash: hashEnrollmentSecret("secret"),
		ExpiresAt: now.Add(time.Nanosecond),
	}
	if err := validateEnrollmentTokenRedeemable(&valid, "secret", now); err != nil {
		t.Fatalf("expected future token to be redeemable, got %v", err)
	}

	expiringNow := valid
	expiringNow.ExpiresAt = now
	err := validateEnrollmentTokenRedeemable(&expiringNow, "secret", now)
	if !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenExpired) {
		t.Fatalf("expected exact-boundary expiry error, got %v", err)
	}

	expired := valid
	expired.ExpiresAt = now.Add(-time.Nanosecond)
	err = validateEnrollmentTokenRedeemable(&expired, "secret", now)
	if !coreerrors.IsCode(err, coreerrors.CodeEnrollmentTokenExpired) {
		t.Fatalf("expected expired token error, got %v", err)
	}
}
