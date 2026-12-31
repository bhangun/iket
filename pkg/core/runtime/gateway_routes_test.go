package runtime

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
)

func TestRegisterProxyFallbackRoutePreservesSpecificRoutePrecedence(t *testing.T) {
	gateway := &Gateway{router: mux.NewRouter()}
	managementCalled := false
	gateway.router.HandleFunc("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		managementCalled = true
		w.WriteHeader(http.StatusNoContent)
	}).Methods(http.MethodGet)

	if err := gateway.RegisterProxyFallbackRoute(); err != nil {
		t.Fatalf("register proxy fallback: %v", err)
	}

	response := httptest.NewRecorder()
	gateway.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if !managementCalled {
		t.Fatal("management route was shadowed by proxy fallback")
	}
	if response.Code != http.StatusNoContent {
		t.Fatalf("expected management status %d, got %d", http.StatusNoContent, response.Code)
	}
}

func TestRegisterProxyFallbackRouteRejectsDuplicateRegistration(t *testing.T) {
	gateway := &Gateway{router: mux.NewRouter()}
	if err := gateway.RegisterProxyFallbackRoute(); err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if err := gateway.RegisterProxyFallbackRoute(); err == nil {
		t.Fatal("expected duplicate registration to fail")
	}
}
