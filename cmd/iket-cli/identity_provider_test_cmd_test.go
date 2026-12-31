package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/golang-jwt/jwt/v4"
)

func TestInspectIdentityProviderIncludesReachabilityAndStrategies(t *testing.T) {
	discoveryHits := 0
	jwksHits := 0
	introspectionHits := 0

	var issuerServer *httptest.Server
	issuerServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discoveryHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":   issuerServer.URL,
				"jwks_uri": issuerServer.URL + "/jwks",
			})
		case "/jwks":
			jwksHits++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]any{
					{"kid": "k1", "kty": "RSA"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer issuerServer.Close()

	introspectionServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectionHits++
		if got := r.Header.Get("Authorization"); got != "Basic "+base64.StdEncoding.EncodeToString([]byte("doctor-client:doctor-secret")) {
			t.Fatalf("unexpected auth header: %q", got)
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer introspectionServer.Close()

	cfg := &iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {
					Type:             "oidc",
					Issuer:           issuerServer.URL,
					JWKSURI:          issuerServer.URL + "/jwks",
					IntrospectionURI: introspectionServer.URL,
					ClientID:         "doctor-client",
					ClientSecretRef:  "literal:doctor-secret",
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {
					Type:     "oidc_jwt",
					Provider: "main",
				},
				"main_oauth2": {
					Type:     "oauth2_introspection",
					Provider: "main",
					ClaimMap: "default",
				},
			},
		},
		Authorization: iketconfig.AuthorizationConfig{
			Policies: map[string]iketconfig.AuthorizationPolicyConfig{
				"orders_access": {
					RolesAny:  []string{"orders.viewer", "orders.admin"},
					GroupsAny: []string{"ops", "platform"},
					ScopesAny: []string{"orders.read", "orders.write"},
					Tenants:   []string{"acme"},
				},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "minimal_user",
								Backends: []iketconfig.Backend{
									{URLPattern: "/"},
								},
							},
							{
								Path:                     "/orders-canary",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								AuthorizationPolicy:      "orders_access",
								IdentityProjectionPreset: "tenant_only",
								Backends: []iketconfig.Backend{
									{URLPattern: "/", Host: "http://orders-canary.internal", Weight: 3},
								},
							},
						},
					},
				},
			},
		},
	}
	cfg.Identity.ClaimMaps = map[string]iketconfig.IdentityClaimMap{
		"default": {
			Subject:  "sub",
			ClientID: "client_id",
			Tenant:   []string{"tenant_id"},
			Roles:    []string{"realm_access.roles"},
			Groups:   []string{"groups"},
			Scopes:   []string{"scope"},
		},
	}

	root := t.TempDir()
	sampleClaimsPath := filepath.Join(root, "claims.json")
	compareClaimsPath := filepath.Join(root, "claims-compare.json")
	if err := os.WriteFile(sampleClaimsPath, []byte(fmt.Sprintf(`{
  "sub": "user-123",
  "client_id": "doctor-client",
  "tenant_id": "acme",
  "scope": "orders.read",
  "groups": ["ops"],
  "realm_access": {"roles": ["orders.viewer"]},
  "iss": %q
}`, issuerServer.URL)), 0644); err != nil {
		t.Fatalf("write sample claims: %v", err)
	}
	if err := os.WriteFile(compareClaimsPath, []byte(fmt.Sprintf(`{
  "sub": "service-456",
  "client_id": "doctor-client",
  "tenant_id": "beta",
  "scope": "orders.write",
  "groups": ["platform"],
  "realm_access": {"roles": ["orders.admin"]},
  "iss": %q
}`, issuerServer.URL)), 0644); err != nil {
		t.Fatalf("write compare claims: %v", err)
	}
	sampleClaims, err := loadSampleClaimsMap(sampleClaimsPath)
	if err != nil {
		t.Fatalf("loadSampleClaimsMap returned error: %v", err)
	}
	compareClaims, err := loadSampleClaimsMap(compareClaimsPath)
	if err != nil {
		t.Fatalf("loadSampleClaimsMap compare returned error: %v", err)
	}

	report, err := inspectIdentityProvider(cfg, "main", "local_config", "", sampleClaimsPath, sampleClaims, "", false, "default", compareClaimsPath, compareClaims, "", false, "orders_access", "/orders", "GET", nil, "", "/orders-canary", "GET", nil, "", "", "", 2*time.Second)
	if err != nil {
		t.Fatalf("inspectIdentityProvider returned error: %v", err)
	}
	if !report.Success || report.Failures != 0 {
		t.Fatalf("expected successful report, got %#v", report)
	}
	if got := strings.Join(report.Strategies, ","); got != "main_jwt,main_oauth2" {
		t.Fatalf("unexpected strategies: %q", got)
	}
	if report.ClaimMap != "default" {
		t.Fatalf("expected inferred claim map default, got %q", report.ClaimMap)
	}
	if report.CompareClaimMap != "default" {
		t.Fatalf("expected compare claim map default, got %q", report.CompareClaimMap)
	}
	if report.AuthorizationPolicy != "orders_access" {
		t.Fatalf("expected authorization policy orders_access, got %q", report.AuthorizationPolicy)
	}
	if report.NormalizedPrincipal == nil || report.NormalizedPrincipal.Subject != "user-123" || report.NormalizedPrincipal.Tenant != "acme" {
		t.Fatalf("expected normalized principal preview, got %#v", report.NormalizedPrincipal)
	}
	if report.ComparedNormalizedPrincipal == nil || report.ComparedNormalizedPrincipal.Subject != "service-456" || report.ComparedNormalizedPrincipal.Tenant != "beta" {
		t.Fatalf("expected compared normalized principal preview, got %#v", report.ComparedNormalizedPrincipal)
	}
	if len(report.NormalizationDiffs) == 0 {
		t.Fatalf("expected normalization diffs, got %#v", report)
	}
	if report.AuthorizationAllowed == nil || !*report.AuthorizationAllowed {
		t.Fatalf("expected primary authorization preview to allow, got %#v", report.AuthorizationAllowed)
	}
	if report.ComparedAuthorizationAllowed == nil || *report.ComparedAuthorizationAllowed {
		t.Fatalf("expected compared authorization preview to deny due to tenant drift, got %#v", report.ComparedAuthorizationAllowed)
	}
	if report.RouteMatched == nil || !*report.RouteMatched {
		t.Fatalf("expected route preview to match, got %#v", report.RouteMatched)
	}
	if report.RouteAccessOutcome != "allowed" || report.RouteAccessReason == "" {
		t.Fatalf("expected primary route access preview to allow, got outcome=%q reason=%q", report.RouteAccessOutcome, report.RouteAccessReason)
	}
	if report.RouteAccessAudit == nil || !report.RouteAccessAudit.Authenticated || report.RouteAccessAudit.Controls == nil || report.RouteAccessAudit.Controls.StrategyName != "main_jwt" || report.RouteAccessAudit.Principal == nil || report.RouteAccessAudit.Principal.Tenant != "acme" {
		t.Fatalf("expected primary route access audit with strategy and principal context, got %#v", report.RouteAccessAudit)
	}
	if report.ComparedRouteAccessOutcome != "denied" || report.ComparedRouteAccessReason != "authorization_policy_denied" {
		t.Fatalf("expected compared route access preview to deny by policy, got outcome=%q reason=%q", report.ComparedRouteAccessOutcome, report.ComparedRouteAccessReason)
	}
	if report.ComparedRouteAccessAudit == nil || !report.ComparedRouteAccessAudit.Authenticated || report.ComparedRouteAccessAudit.Principal == nil || report.ComparedRouteAccessAudit.Principal.Tenant != "beta" || !strings.Contains(strings.Join(report.ComparedRouteAccessAudit.Notes, " "), "authorization_policy denial reason") {
		t.Fatalf("expected compared route access audit with policy denial context, got %#v", report.ComparedRouteAccessAudit)
	}
	reportJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	if !strings.Contains(string(reportJSON), `"route_access_audit"`) || !strings.Contains(string(reportJSON), `"compared_route_access_audit"`) {
		t.Fatalf("expected JSON report to include route access audit fields, got %s", reportJSON)
	}
	if got := report.ProjectedHeaders["X-Iket-Subject"]; len(got) != 1 || got[0] != "user-123" {
		t.Fatalf("expected primary projected subject header, got %#v", report.ProjectedHeaders)
	}
	if got := report.ComparedProjectedHeaders["X-Iket-Tenant"]; len(got) != 1 || got[0] != "beta" {
		t.Fatalf("expected compared projected tenant header, got %#v", report.ComparedProjectedHeaders)
	}
	if report.RoutePolicyInspection == nil {
		t.Fatalf("expected route policy inspection details, got nil")
	}
	if len(report.RoutePolicyInspection.AppliedIdentityProjectionPresets) == 0 || report.RoutePolicyInspection.AppliedIdentityProjectionPresets[0].Name != "minimal_user" {
		t.Fatalf("expected applied identity projection preset details, got %#v", report.RoutePolicyInspection.AppliedIdentityProjectionPresets)
	}
	if report.RoutePolicyInspection.IdentityProjectionFieldSources["ClientIDHeader"] != "preset:minimal_user" {
		t.Fatalf("expected client-id projection field source from minimal_user preset, got %#v", report.RoutePolicyInspection.IdentityProjectionFieldSources)
	}
	if report.SelectedBackend == nil || report.SelectedBackend.EffectiveHost != "http://orders.internal" {
		t.Fatalf("expected selected backend preview, got %#v", report.SelectedBackend)
	}
	if len(report.BackendCandidates) != 1 || report.BackendCandidates[0].EffectiveHost != "http://orders.internal" {
		t.Fatalf("expected backend candidate preview, got %#v", report.BackendCandidates)
	}
	if report.CompareRoutePath != "/orders-canary" || report.CompareRouteMethod != "GET" {
		t.Fatalf("expected compare route inputs, got path=%q method=%q", report.CompareRoutePath, report.CompareRouteMethod)
	}
	if report.ComparedRouteMatched == nil || !*report.ComparedRouteMatched {
		t.Fatalf("expected compared route preview to match, got %#v", report.ComparedRouteMatched)
	}
	if got := report.ComparedProjectedHeaders["X-Iket-Tenant"]; len(got) != 1 || got[0] != "beta" {
		t.Fatalf("expected compared projected tenant header for compare route, got %#v", report.ComparedProjectedHeaders)
	}
	if report.ComparedSelectedBackend == nil || report.ComparedSelectedBackend.EffectiveHost != "http://orders-canary.internal" {
		t.Fatalf("expected compared selected backend preview, got %#v", report.ComparedSelectedBackend)
	}
	if len(report.RouteContractDiffs) == 0 {
		t.Fatalf("expected route contract diffs, got %#v", report.RouteContractDiffs)
	}
	if discoveryHits != 1 || jwksHits != 1 || introspectionHits != 1 {
		t.Fatalf("expected one hit each, got discovery=%d jwks=%d introspection=%d", discoveryHits, jwksHits, introspectionHits)
	}
	output := captureStdout(t, func() {
		if err := printIdentityProviderTestReport(report); err != nil {
			t.Fatalf("printIdentityProviderTestReport returned error: %v", err)
		}
	})
	for _, expected := range []string{
		"Identity provider test for main",
		"source: local_config",
		"strategies: main_jwt, main_oauth2",
		"claim_map: default",
		"compare_claim_map: default",
		"authorization_policy: orders_access",
		"normalized_principal: source=jwt",
		"compared_normalized_principal: source=jwt",
		"authorization_allowed: true",
		"compared_authorization_allowed: false",
		"route_path: /orders",
		"route_method: GET",
		"compare_route_path: /orders-canary",
		"compare_route_method: GET",
		"route_matched: true",
		"compared_route_matched: true",
		"route_access_outcome: allowed",
		"route_access_authenticated: true",
		"route_access_principal: source=jwt subject=user-123 client_id=doctor-client",
		"compared_route_access_outcome: denied",
		"compared_route_access_authenticated: true",
		"compared_route_access_principal: source=jwt subject=service-456 client_id=doctor-client",
		"projected_headers: X-Iket-Client-Id=doctor-client; X-Iket-Subject=user-123",
		"compared_projected_headers: X-Iket-Tenant=beta",
		"available_identity_projection_presets:",
		"applied_identity_projection_presets: minimal_user@preset[ClientIDHeader,SubjectHeader]",
		"identity_projection_field_sources: ClientIDHeader=preset:minimal_user,SubjectHeader=preset:minimal_user",
		"selected_backend: index=0 host=http://orders.internal pattern=/ weight=1",
		"compared_selected_backend: index=0 host=http://orders-canary.internal pattern=/ weight=3",
		"backend_candidates: #0 host=http://orders.internal weight=1 reason=selected_config",
		"route_contract_diffs: route_path: \"/orders\" -> \"/orders-canary\"",
		"normalization_diffs:",
		"discovery succeeded",
		"JWKS reachable",
		"introspection endpoint reachable",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestInspectIdentityProviderSupportsBearerTokenRoutePreview(t *testing.T) {
	cfg := &iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://issuer.example.com",
				},
			},
			ClaimMaps: map[string]iketconfig.IdentityClaimMap{
				"default": {
					Subject:  "sub",
					ClientID: "client_id",
					Tenant:   []string{"tenant_id"},
					Scopes:   []string{"scope"},
				},
			},
		},
		Auth: iketconfig.AuthConfig{
			Strategies: map[string]iketconfig.AuthStrategyConfig{
				"main_jwt": {
					Type:     "oidc_jwt",
					Provider: "main",
					ClaimMap: "default",
				},
			},
		},
		Services: []iketconfig.ServiceConfig{
			{
				Version: 1,
				Services: []iketconfig.Service{
					{
						Name: "orders",
						Host: "http://orders.internal",
						Routes: []iketconfig.RouterConfig{
							{
								Path:                     "/orders",
								Method:                   "GET",
								RequireAuth:              true,
								AuthStrategy:             "main_jwt",
								IdentityProjectionPreset: "minimal_user",
								Backends: []iketconfig.Backend{
									{URLPattern: "/"},
								},
							},
						},
					},
				},
			},
		},
	}

	primaryToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-123",
		"client_id": "doctor-client",
		"tenant_id": "acme",
		"scope":     "orders.read",
		"iss":       "https://issuer.example.com",
	})
	compareToken := testUnsignedJWT(t, jwt.MapClaims{
		"sub":       "user-789",
		"client_id": "doctor-client",
		"tenant_id": "beta",
		"scope":     "orders.write",
		"iss":       "https://issuer.example.com",
	})

	report, err := inspectIdentityProvider(cfg, "main", "local_config", "", "", nil, primaryToken, false, "", "", nil, compareToken, false, "", "/orders", "GET", nil, "", "", "", nil, "", "", "", 2*time.Second)
	if err != nil {
		t.Fatalf("inspectIdentityProvider returned error: %v", err)
	}
	if report.NormalizedPrincipal == nil || report.NormalizedPrincipal.Subject != "user-123" {
		t.Fatalf("expected primary token-derived principal preview, got %#v", report.NormalizedPrincipal)
	}
	if report.ComparedNormalizedPrincipal == nil || report.ComparedNormalizedPrincipal.Subject != "user-789" {
		t.Fatalf("expected compared token-derived principal preview, got %#v", report.ComparedNormalizedPrincipal)
	}
	if report.RouteMatched == nil || !*report.RouteMatched {
		t.Fatalf("expected token-backed route preview to match, got %#v", report.RouteMatched)
	}
	if len(report.NormalizationDiffs) == 0 {
		t.Fatalf("expected normalization diffs for token-derived principals, got %#v", report.NormalizationDiffs)
	}
	if len(report.Checks) == 0 {
		t.Fatalf("expected provider checks, got none")
	}
}

func TestInspectIdentityProviderRequiresCompleteLDAPBindInputs(t *testing.T) {
	cfg := &iketconfig.Config{
		Identity: iketconfig.IdentityConfig{
			Providers: map[string]iketconfig.IdentityProviderConfig{
				"directory": {
					Type:           "ldap",
					URL:            "ldap://127.0.0.1:1",
					BaseDN:         "dc=example,dc=com",
					UserFilter:     "(uid={{username}})",
					UserDNTemplate: "uid={{username}},dc=example,dc=com",
				},
			},
		},
	}

	report, err := inspectIdentityProvider(cfg, "directory", "local_config", "", "", nil, "", false, "", "", nil, "", false, "", "", "GET", nil, "", "", "", nil, "", "alice", "", 10*time.Millisecond)
	if err != nil {
		t.Fatalf("inspectIdentityProvider returned error: %v", err)
	}
	if report.Success || report.Failures == 0 {
		t.Fatalf("expected incomplete LDAP bind inputs to fail the report, got %#v", report)
	}
	found := false
	for _, check := range report.Checks {
		if strings.Contains(check.Message, "LDAP bind check requires both --ldap-username and --ldap-password-ref") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected LDAP bind input failure in checks, got %#v", report.Checks)
	}
}

func testUnsignedJWT(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte("test-secret"))
	if err != nil {
		t.Fatalf("SignedString returned error: %v", err)
	}
	return signed
}
