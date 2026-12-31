package api

import (
	"strings"
	"testing"
)

func TestSanitizedClientCommonNameNormalizesAndCaps(t *testing.T) {
	got := sanitizedClientCommonName(" Laptop Admin! ")
	if got != "laptop-admin" {
		t.Fatalf("expected laptop-admin, got %q", got)
	}

	long := sanitizedClientCommonName(strings.Repeat("A", maxClientCommonNameLength+20))
	if len(long) != maxClientCommonNameLength {
		t.Fatalf("expected common name length %d, got %d", maxClientCommonNameLength, len(long))
	}
	if long != strings.Repeat("a", maxClientCommonNameLength) {
		t.Fatalf("unexpected capped common name: %q", long)
	}
}
