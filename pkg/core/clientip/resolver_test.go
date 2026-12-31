package clientip

import (
	"strings"
	"testing"
)

func TestResolveIgnoresForwardingHeadersFromUntrustedPeer(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}

	got := Resolve("192.0.2.10:443", []string{"198.51.100.7"}, trusted)
	if got != "192.0.2.10" {
		t.Fatalf("got %q, want direct peer", got)
	}
}

func TestResolveWalksTrustedProxyChainRightToLeft(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8", "192.0.2.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	got := Resolve("10.0.0.9:443", []string{"198.51.100.7, 192.0.2.8"}, trusted)
	if got != "198.51.100.7" {
		t.Fatalf("got %q, want original client", got)
	}
}

func TestResolveFailsClosedForMalformedOrOversizedChain(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}

	oversized := strings.TrimSuffix(strings.Repeat("198.51.100.7,", maxForwardedHops+1), ",")
	for _, chain := range []string{"198.51.100.7, garbage", oversized} {
		got := Resolve("10.0.0.9:443", []string{chain}, trusted)
		if got != "10.0.0.9" {
			t.Fatalf("chain %q resolved to %q; want direct peer", chain, got)
		}
	}
}

func TestParseCIDRsRejectsInvalidAndDeduplicates(t *testing.T) {
	if _, err := ParseCIDRs([]string{"10.0.0.1"}); err == nil {
		t.Fatal("expected CIDR error")
	}

	networks, err := ParseCIDRs([]string{"10.0.0.0/8", "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(networks) != 1 {
		t.Fatalf("got %d networks, want 1", len(networks))
	}
}

func TestDirectPeerIPNeverReadsForwardingHeaders(t *testing.T) {
	if got := DirectPeerIP("192.0.2.10:443"); got != "192.0.2.10" {
		t.Fatalf("got %q, want direct peer", got)
	}
}
