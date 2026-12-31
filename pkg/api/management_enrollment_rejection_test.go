package api

import (
	"net/http"
	"testing"

	coreerrors "github.com/bhangun/iket/pkg/core/errors"
)

func TestEnrollmentTokenRejectionIsUniformUnauthorized(t *testing.T) {
	err := enrollmentTokenRejectedError()
	if got := coreerrors.CodeOf(err); got != coreerrors.CodeEnrollmentTokenInvalid {
		t.Fatalf("error code = %q, want %q", got, coreerrors.CodeEnrollmentTokenInvalid)
	}
	if got := coreerrors.HTTPStatusForCode(coreerrors.CodeOf(err)); got != http.StatusUnauthorized {
		t.Fatalf("HTTP status = %d, want %d", got, http.StatusUnauthorized)
	}
}
