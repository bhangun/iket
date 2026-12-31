package api

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bhangun/iket/pkg/config"
)

func TestManagementSecurityMiddlewareInstallsVerifiedActor(t *testing.T) {
	api := &ManagementAPI{managementPolicies: map[string]string{
		managementPolicyKey(http.MethodPut, "/api/v1/gateway/config"): "gateway.config.write",
	}}
	api.SetSecurityConfig(config.SecurityConfig{
		EnableBasicAuth: true,
		BasicAuthUsers: map[string]string{"alice": "correct-secret"},
	})
	var gotActor string
	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotActor = managementActorFromRequest(r)
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config", nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	req.SetBasicAuth("alice", "correct-secret")
	req.Header.Set("X-Management-Actor", "forged-admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", rec.Code)
	}
	if gotActor != "alice" {
		t.Fatalf("expected authenticated actor alice, got %q", gotActor)
	}
}

func TestManagementActorFallbackDoesNotReadHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/routes", nil)
	req.Header.Set("X-Management-Actor", "forged-admin")
	if got := managementActorFromRequest(req); got != unknownManagementActor {
		t.Fatalf("expected safe fallback %q, got %q", unknownManagementActor, got)
	}
}
