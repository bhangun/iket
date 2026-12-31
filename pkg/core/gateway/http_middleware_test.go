package gateway

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/requestcontext"
	"github.com/bhangun/iket/pkg/logging"
)

type http3TransportStub struct {
	setHeaders func(http.Header) error
}

func (s *http3TransportStub) ListenAndServe() error { return nil }

func (s *http3TransportStub) Shutdown(context.Context) error { return nil }

func (s *http3TransportStub) SetQUICHeaders(h http.Header) error {
	if s.setHeaders != nil {
		return s.setHeaders(h)
	}
	return nil
}

func TestGetIPUsesDirectPeerAndIgnoresForwardedHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://gateway.local/api/v1/enroll", nil)
	req.RemoteAddr = "192.0.2.10:4321"
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	req.Header.Set("X-Real-IP", "203.0.113.8")
	req.Header.Set("Proxy-Client-IP", "203.0.113.9")

	if got := getIP(req); got != "192.0.2.10" {
		t.Fatalf("getIP() = %q, want direct peer address 192.0.2.10", got)
	}
}

func TestGetIPSupportsIPv6PeerAndUnsplitAddress(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "[2001:db8::10]:443"
	if got := getIP(req); got != "2001:db8::10" {
		t.Fatalf("IPv6 getIP() = %q, want 2001:db8::10", got)
	}

	req.RemoteAddr = "not-an-ip-peer"
	if got := getIP(req); got != "not-an-ip-peer" {
		t.Fatalf("fallback getIP() = %q, want raw peer value", got)
	}
}

func TestWrapHandlerWithHTTP3AdvertisementOnlyAddsAltSvcForTLSRequests(t *testing.T) {
	wrapped := wrapHandlerWithHTTP3Advertisement(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), &http3TransportStub{
		setHeaders: func(h http.Header) error {
			h.Set("Alt-Svc", `h3=":8443"; ma=2592000`)
			return nil
		},
	})

	tlsReq := httptest.NewRequest(http.MethodGet, "https://gateway.local/auth", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	wrapped.ServeHTTP(tlsRec, tlsReq)
	if got := tlsRec.Header().Get("Alt-Svc"); got == "" {
		t.Fatalf("expected Alt-Svc header on TLS request")
	}

	plainReq := httptest.NewRequest(http.MethodGet, "http://gateway.local/auth", nil)
	plainRec := httptest.NewRecorder()
	wrapped.ServeHTTP(plainRec, plainReq)
	if got := plainRec.Header().Get("Alt-Svc"); got != "" {
		t.Fatalf("expected no Alt-Svc header on plain HTTP request, got %q", got)
	}
}

func TestRouteContextMiddlewarePublishesRequestAttribution(t *testing.T) {
	gateway := &Gateway{
		config: &config.Config{
			Services: []config.ServiceConfig{{
				Services: []config.Service{{
					Name: "orders",
					Host: "http://orders.internal",
					Routes: []config.RouterConfig{{
						Name:    "get-order",
						Path:    "/tenants/{realm}/orders/{id}",
						Methods: []string{http.MethodGet},
					}},
				}},
			}},
		},
		logger: logging.NewLogger(false),
	}

	var attribution requestcontext.Attribution
	var ok bool
	handler := gateway.routeContextMiddleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attribution, ok = requestcontext.AttributionFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/tenants/acme/orders/ord-1", nil)
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("expected request to pass, got %d", resp.Code)
	}
	if !ok {
		t.Fatalf("expected request attribution in context")
	}
	if attribution.TenantRealm != "acme" ||
		attribution.ServiceName != "orders" ||
		attribution.RouteName != "get-order" ||
		attribution.RoutePath != "/tenants/{realm}/orders/{id}" {
		t.Fatalf("unexpected request attribution: %+v", attribution)
	}
}

func TestResolveClientIPRequiresTrustedDirectPeer(t *testing.T) {
	trusted, err := parseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "192.0.2.10:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	if got := resolveClientIP(req, trusted); got != "192.0.2.10" {
		t.Fatalf("untrusted peer resolved to %q; want direct peer", got)
	}
}

func TestResolveClientIPWalksForwardedChainRightToLeft(t *testing.T) {
	trusted, err := parseTrustedProxyCIDRs([]string{"10.0.0.0/8", "192.0.2.0/24"})
	if err != nil { t.Fatal(err) }
	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
	req.RemoteAddr = "10.0.0.9:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.7, 192.0.2.8")
	if got := resolveClientIP(req, trusted); got != "198.51.100.7" {
		t.Fatalf("trusted chain resolved to %q; want 198.51.100.7", got)
	}
}

func TestResolveClientIPRejectsMalformedOrOversizedForwardedChain(t *testing.T) {
	trusted, err := parseTrustedProxyCIDRs([]string{"10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	for _, forwarded := range []string{"198.51.100.7, garbage", strings.Repeat("198.51.100.7,", 33)} {
		req := httptest.NewRequest(http.MethodGet, "http://gateway.local/", nil)
		req.RemoteAddr = "10.0.0.9:443"
		req.Header.Set("X-Forwarded-For", forwarded)
		if got := resolveClientIP(req, trusted); got != "10.0.0.9" {
			t.Fatalf("malformed chain resolved to %q; want direct peer", got)
		}
	}
}

func TestParseTrustedProxyCIDRsRejectsInvalidAndDeduplicates(t *testing.T) {
	if _, err := parseTrustedProxyCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected invalid CIDR to be rejected")
	}
	networks, err := parseTrustedProxyCIDRs([]string{"10.0.0.0/8", "10.0.0.0/8"})
	if err != nil { t.Fatal(err) }
	if len(networks) != 1 { t.Fatalf("got %d networks, want 1", len(networks)) }
}
