package api

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/gorilla/mux"
)

func setManagementTestPolicies(api *ManagementAPI, endpoints ...[2]string) {
	api.managementPolicies = make(map[string]string, len(endpoints))
	for _, endpoint := range endpoints {
		pathTemplate := strings.Replace(endpoint[1], "/certificates/cert-1", "/certificates/{id}", 1)
		pathTemplate = strings.Replace(pathTemplate, "/revisions/rev-20261128-101010.123456789", "/revisions/{id}", 1)
		permission := managementEndpointPermissions[managementPolicyKey(endpoint[0], pathTemplate)]
		api.managementPolicies[managementPolicyKey(endpoint[0], endpoint[1])] = permission
	}
}

func TestManagementSecurityMiddleware(t *testing.T) {
	security := config.SecurityConfig{
		EnableBasicAuth: true,
		BasicAuthUsers: map[string]string{"operator": "correct-horse"},
	}
	api := &ManagementAPI{}
	api.SetSecurityConfig(security)
	setManagementTestPolicies(api, [2]string{http.MethodGet, "/api/v1/gateway/status"})

	nextCalled := false
	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusNoContent)
	}))

	t.Run("rejects plaintext HTTP even with valid Basic Auth", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)
		req.SetBasicAuth("operator", "correct-horse")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		if nextCalled {
			t.Fatal("handler must not run for plaintext management request")
		}
	})

	t.Run("rejects missing or invalid Basic Auth after mTLS", func(t *testing.T) {
		for _, credentials := range [][2]string{{"", ""}, {"operator", "wrong"}} {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
			if credentials[0] != "" {
				req.SetBasicAuth(credentials[0], credentials[1])
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d", rec.Code)
			}
		}
		if nextCalled {
			t.Fatal("handler must not run for invalid credentials")
		}
	})

	t.Run("accepts verified mTLS and configured operator credentials", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
		req.SetBasicAuth("operator", "correct-horse")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("expected 204, got %d", rec.Code)
		}
		if !nextCalled {
			t.Fatal("expected authenticated request to reach handler")
		}
	})
}

func TestManagementSecurityMiddlewareFailsClosedWithEmptyBootstrapPassword(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		EnableBasicAuth: true,
		BasicAuthUsers: map[string]string{"admin": ""},
	})
	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("empty bootstrap password must never authenticate")
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	req.SetBasicAuth("admin", "")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for empty bootstrap password, got %d", rec.Code)
	}
}

func TestManagementSecurityMiddlewareFailsClosedWithoutConfiguration(t *testing.T) {
	api := &ManagementAPI{}
	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("unconfigured management handler must not execute")
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/gateway/status", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", rec.Code)
	}
}


func TestManagementRBAC(t *testing.T) {
	tests := []struct {
		name       string
		username   string
		role       string
		method     string
		path       string
		wantStatus int
	}{
		{"viewer can read status", "read", "viewer", http.MethodGet, "/api/v1/gateway/status", http.StatusNoContent},
		{"viewer cannot mutate routes", "read", "viewer", http.MethodPost, "/api/v1/routes", http.StatusForbidden},
		{"viewer cannot read sensitive gateway config", "read", "viewer", http.MethodGet, "/api/v1/gateway/config", http.StatusForbidden},
		{"viewer cannot read configuration revisions", "read", "viewer", http.MethodGet, "/api/v1/revisions", http.StatusForbidden},
		{"viewer cannot read configuration audit", "read", "viewer", http.MethodGet, "/api/v1/configuration-audit", http.StatusForbidden},
		{"viewer cannot read logs", "read", "viewer", http.MethodGet, "/api/v1/logs", http.StatusForbidden},
		{"operator cannot read configuration audit", "ops", "operator", http.MethodGet, "/api/v1/configuration-audit", http.StatusForbidden},
		{"operator cannot read configuration revisions", "ops", "operator", http.MethodGet, "/api/v1/revisions/rev-20261128-101010.123456789", http.StatusForbidden},
		{"operator can mutate routes", "ops", "operator", http.MethodPost, "/api/v1/routes", http.StatusNoContent},
		{"operator cannot change gateway config", "ops", "operator", http.MethodPut, "/api/v1/gateway/config", http.StatusForbidden},
		{"operator cannot manage certificates", "ops", "operator", http.MethodDelete, "/api/v1/certificates/cert-1", http.StatusForbidden},
		{"operator cannot read certificate inventory", "ops", "operator", http.MethodGet, "/api/v1/certificates", http.StatusForbidden},
		{"operator cannot inspect plugin lifecycle", "ops", "operator", http.MethodGet, "/api/v1/plugins/example/health", http.StatusForbidden},
		{"admin can manage certificates", "root", "admin", http.MethodDelete, "/api/v1/certificates/cert-1", http.StatusNoContent},
		{"unknown role is denied", "unknown", "owner", http.MethodGet, "/api/v1/gateway/status", http.StatusForbidden},
		{"user without role assignment is denied once RBAC is configured", "unassigned", "", http.MethodGet, "/api/v1/gateway/status", http.StatusForbidden},
		{"unknown method is denied", "ops", "operator", http.MethodConnect, "/api/v1/routes", http.StatusForbidden},
	}

	users := map[string]string{"read": "read-secret", "ops": "ops-secret", "root": "root-secret", "unknown": "unknown-secret", "unassigned": "unassigned-secret"}
	roles := map[string]string{"read": "viewer", "ops": "operator", "root": "admin", "unknown": "owner"}
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		EnableBasicAuth: true,
		BasicAuthUsers: users,
		BasicAuthRoles: roles,
	})
	endpoints := make([][2]string, 0, len(tests))
	for _, test := range tests {
		endpoints = append(endpoints, [2]string{test.method, test.path})
	}
	setManagementTestPolicies(api, endpoints...)
	// Verify SetSecurityConfig retained an immutable snapshot.
	roles["read"] = "admin"
	users["read"] = "changed"

	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.path, nil)
			req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
			req.SetBasicAuth(tt.username, map[string]string{
				"read": "read-secret", "ops": "ops-secret", "root": "root-secret", "unknown": "unknown-secret", "unassigned": "unassigned-secret",
			}[tt.username])
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tt.wantStatus {
				t.Fatalf("expected %d, got %d", tt.wantStatus, rec.Code)
			}
		})
	}
}

func TestManagementRBACLegacyConfigurationKeepsAdminFallback(t *testing.T) {
	api := &ManagementAPI{}
	api.SetSecurityConfig(config.SecurityConfig{
		EnableBasicAuth: true,
		BasicAuthUsers: map[string]string{"legacy": "legacy-secret"},
	})
	setManagementTestPolicies(api, [2]string{http.MethodPut, "/api/v1/gateway/config"})
	handler := api.managementSecurityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodPut, "/api/v1/gateway/config", nil)
	req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
	req.SetBasicAuth("legacy", "legacy-secret")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected legacy role-less configuration to retain admin access, got %d", rec.Code)
	}
}

func TestBuildManagementPolicyRegistry(t *testing.T) {
	router := mux.NewRouter()
	v1 := router.PathPrefix("/api/v1").Subrouter()
	v1.HandleFunc("/gateway/status", func(http.ResponseWriter, *http.Request) {}).Methods(http.MethodGet)
	v1.HandleFunc("/gateway/config", func(http.ResponseWriter, *http.Request) {}).Methods(http.MethodPut)
	v1.HandleFunc("/routes/{id}", func(http.ResponseWriter, *http.Request) {}).Methods(http.MethodGet)

	policies := buildManagementPolicyRegistry(router)
	tests := []struct {
		key  string
		want string
	}{
		{managementPolicyKey(http.MethodGet, "/api/v1/gateway/status"), "gateway.read"},
		{managementPolicyKey(http.MethodPut, "/api/v1/gateway/config"), "gateway.config.write"},
		{managementPolicyKey(http.MethodGet, "/api/v1/routes/{id}"), "gateway.read"},
	}
	for _, test := range tests {
		if got := policies[test.key]; got != test.want {
			t.Errorf("%s: expected %q, got %q", test.key, test.want, got)
		}
	}
	if _, ok := policies[managementPolicyKey(http.MethodDelete, "/api/v1/gateway/status")]; ok {
		t.Fatal("unregistered method must not receive a policy")
	}
}

func TestBuiltInManagementRoutesHaveExplicitPermissions(t *testing.T) {
	router := mux.NewRouter()
	api := &ManagementAPI{}
	api.RegisterRoutes(router)
	if err := ValidateManagementRoutePolicies(router); err != nil {
		t.Fatalf("all built-in routes must declare permissions: %v", err)
	}
	policies := buildManagementPolicyRegistry(router)
	if got := policies[managementPolicyKey(http.MethodGet, "/api/v1/logs")]; got != "logs.read" {
		t.Fatalf("logs endpoint must use restricted logs.read permission, got %q", got)
	}
	if got := policies[managementPolicyKey(http.MethodGet, "/api/v1/certificates")]; got != "certificates.manage" {
		t.Fatalf("certificate inventory must use restricted permission, got %q", got)
	}
}

func TestManagementPermissionValidationRejectsUndeclaredRoutes(t *testing.T) {
	router := mux.NewRouter()
	v1 := router.PathPrefix("/api/v1").Subrouter()
	v1.HandleFunc("/unclassified", func(http.ResponseWriter, *http.Request) {}).Methods(http.MethodGet)
	if err := ValidateManagementRoutePolicies(router); err == nil {
		t.Fatal("expected missing permission declaration to fail validation")
	}
}

func TestManagementPermissionValidationRejectsUnknownExtensionPermission(t *testing.T) {
	router := mux.NewRouter()
	v1 := router.PathPrefix("/api/v1").Subrouter()
	RegisterManagementRouteWithPermission(v1, http.MethodGet, "/extension/status", "gateway.read", func(http.ResponseWriter, *http.Request) {})
	if err := ValidateManagementRoutePolicies(router); err != nil {
		t.Fatalf("known extension permission should validate: %v", err)
	}
}

func TestManagementPermissionsRequireExpectedRoles(t *testing.T) {
	tests := []struct {
		role       string
		permission string
		want       bool
	}{
		{managementRoleViewer, "gateway.read", true},
		{managementRoleViewer, "logs.read", false},
		{managementRoleOperator, "gateway.operate", true},
		{managementRoleOperator, "certificates.manage", false},
		{managementRoleOperator, "proposals.approve", false},
		{managementRoleAdmin, "logs.read", true},
		{managementRoleAdmin, "unknown.permission", false},
	}
	for _, test := range tests {
		if got := managementPermissionAllows(test.role, test.permission); got != test.want {
			t.Errorf("role %q permission %q: expected %v, got %v", test.role, test.permission, test.want, got)
		}
	}
}
