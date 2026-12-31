package compiler

import "testing"

func TestMaxInFlightRequestsUsesDefaultAndConfiguredLimit(t *testing.T) {
	if got := maxInFlightRequests(0); got != 1000 {
		t.Fatalf("default limit = %d, want 1000", got)
	}
	if got := maxInFlightRequests(64); got != 64 {
		t.Fatalf("configured limit = %d, want 64", got)
	}
}
