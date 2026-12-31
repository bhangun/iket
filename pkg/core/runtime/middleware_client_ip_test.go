package runtime

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtractClientIPIgnoresSpoofedHeadersFromUntrustedPeer(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "192.0.2.10:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Real-IP", "198.51.100.8")
	req.Header.Set("Forwarded", "for=198.51.100.9")
	if got := extractClientIP(req, []string{"10.0.0.0/8"}); got != "192.0.2.10" {
		t.Fatalf("got %q, want direct peer", got)
	}
}

func TestExtractClientIPUsesConfiguredTrustedProxyChain(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "10.0.0.9:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 192.0.2.8")
	if got := extractClientIP(req, []string{"10.0.0.0/8", "192.0.2.0/24"}); got != "198.51.100.7" {
		t.Fatalf("got %q, want original client", got)
	}
}

func TestExtractClientIPFailsClosedForInvalidProxyConfig(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "192.0.2.10:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := extractClientIP(req, []string{"not-a-cidr"}); got != "192.0.2.10" {
		t.Fatalf("got %q, want direct peer", got)
	}
}
