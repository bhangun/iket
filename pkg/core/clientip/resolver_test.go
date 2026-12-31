package clientip

import (
	"net/http"
	"testing"
)

func TestResolveIgnoresForwardingHeadersFromUntrustedPeer(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	got := Resolve("192.0.2.10:443", []string{"198.51.100.7"}, trusted)
	if got != "192.0.2.10" { t.Fatalf("got %q, want direct peer", got) }
}

func TestResolveWalksTrustedProxyChainRightToLeft(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8", "192.0.2.0/24"})
	if err != nil { t.Fatal(err) }
	got := Resolve("10.0.0.9:443", []string{"198.51.100.7, 192.0.2.8"}, trusted)
	if got != "198.51.100.7" { t.Fatalf("got %q, want original client", got) }
}

func TestResolveFailsClosedForMalformedOrOversizedChain(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	for _, chain := range []string{"198.51.100.7, garbage", "198.51.100.7, 198.51.100.8, 198.51.100.9, 198.51.100.10, 198.51.100.11, 198.51.100.12, 198.51.100.13, 198.51.100.14, 198.51.100.15, 198.51.100.16, 198.51.100.17, 198.51.100.18, 198.51.100.19, 198.51.100.20, 198.51.100.21, 198.51.100.22, 198.51.100.23, 198.51.100.24, 198.51.100.25, 198.51.100.26, 198.51.100.27, 198.51.100.28, 198.51.100.29, 198.51.100.30, 198.51.100.31, 198.51.100.32, 198.51.100.33, 198.51.100.34, 198.51.100.35, 198.51.100.36, 198.51.100.37, 198.51.100.38, 198.51.100.39"} {
		got := Resolve("10.0.0.9:443", []string{chain}, trusted)
		if got != "10.0.0.9" { t.Fatalf("chain %q resolved to %q; want direct peer", chain, got) }
	}
}

func TestParseCIDRsRejectsInvalidAndDeduplicates(t *testing.T) {
	if _, err := ParseCIDRs([]string{"10.0.0.1"}); err == nil { t.Fatal("expected CIDR error") }
	networks, err := ParseCIDRs([]string{"10.0.0.0/8", "10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	if len(networks) != 1 { t.Fatalf("got %d networks, want 1", len(networks)) }
}

func TestResolveDoesNotTrustOtherForwardingHeaders(t *testing.T) {
	trusted, err := ParseCIDRs([]string{"10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	req, _ := http.NewRequest(http.MethodGet, "http://example.test", nil)
	req.RemoteAddr = "192.0.2.10:443"
	req.Header.Set("X-Real-IP", "198.51.100.7")
	if got := Resolve(req.RemoteAddr, req.Header.Values("X-Forwarded-For"), trusted); got != "192.0.2.10" {
		t.Fatalf("got %q, want direct peer", got)
	}
}
