package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
	"github.com/golang-jwt/jwt/v4"
)

func TestSimulateFromLocalFilesIncludesIdentityProjectionSummary(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
`
	serviceYAML := `version: 1
identityProjectionPresets:
  minimal_user:
    subjectHeader: "X-Iket-Subject"
    clientIDHeader: "X-Iket-Client-ID"
services:
  - name: "orders"
    host: "http://orders:8080"
    routes:
      - path: "/orders"
        method: GET
        requireAuth: true
        auth_plugin: jwt
        identityProjectionPreset: "minimal_user"
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	result, err := simulateFromLocalFiles("/orders", "GET", nil, "", configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFiles returned error: %v", err)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	route := result.Routes[0]
	if !route.Matched {
		t.Fatalf("expected route to match")
	}
	if got := route.EffectiveIdentityProjection["SubjectHeader"]; got != "X-Iket-Subject" {
		t.Fatalf("expected effective subject projection header, got %#v", got)
	}
	if len(route.AppliedIdentityProjectionPresets) != 1 || route.AppliedIdentityProjectionPresets[0].Name != "minimal_user" {
		t.Fatalf("expected applied preset minimal_user, got %#v", route.AppliedIdentityProjectionPresets)
	}
	if got := route.IdentityProjectionFieldSources["SubjectHeader"]; got != "preset:minimal_user" {
		t.Fatalf("expected field source preset:minimal_user, got %q", got)
	}
	if route.AccessOutcome != "denied" || route.AccessReason == "" {
		t.Fatalf("expected access explanation for protected route, got %#v", route)
	}
}

func TestSimulateFromLocalFilesUsesHeadersAndBucketKeyForRouteSelection(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    routes:
      - path: "/orders"
        method: GET
        matchHeaders:
          X-Tenant: alpha
        matchPercent: 100
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	headers := http.Header{}
	headers.Set("X-Tenant", "alpha")
	result, err := simulateFromLocalFiles("/orders", "GET", headers, "tenant-a", configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFiles returned error: %v", err)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	if !result.Routes[0].Matched {
		t.Fatalf("expected route to match when header and bucket key are supplied")
	}
	if got := result.SampleHeaders["X-Tenant"]; len(got) != 1 || got[0] != "alpha" {
		t.Fatalf("expected sample headers to be preserved, got %#v", result.SampleHeaders)
	}
	if result.BucketKey != "tenant-a" {
		t.Fatalf("expected bucket key tenant-a, got %q", result.BucketKey)
	}
}

func TestSimulateFromLocalFilesIncludesSelectedBackendSummary(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders-default:8080"
    routes:
      - path: "/orders"
        method: GET
        backend:
          - host: http://orders-v1:8080
            url_pattern: /v1/orders
            weight: 1
          - host: http://orders-v2:8080
            url_pattern: /v2/orders
            weight: 3
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	result, err := simulateFromLocalFiles("/orders", "GET", nil, "sticky-client", configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFiles returned error: %v", err)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	route := result.Routes[0]
	if !route.Matched {
		t.Fatalf("expected route to match")
	}
	if route.SelectedBackendHost == "" {
		t.Fatalf("expected selected backend host to be populated")
	}
	if route.SelectedBackendTotalWeight != 4 {
		t.Fatalf("expected total backend weight 4, got %d", route.SelectedBackendTotalWeight)
	}
	if route.SelectedBackendWeight == 0 {
		t.Fatalf("expected selected backend weight to be populated")
	}
	if len(route.BackendCandidates) != 2 {
		t.Fatalf("expected 2 backend candidates, got %#v", route.BackendCandidates)
	}
	if !route.BackendCandidates[0].Preferred || !route.BackendCandidates[0].Selected {
		t.Fatalf("expected first backend candidate to be preferred and selected, got %#v", route.BackendCandidates[0])
	}
	if route.BackendCandidates[0].Mode != "config_only" {
		t.Fatalf("expected config_only backend candidate mode, got %#v", route.BackendCandidates[0])
	}
}

func TestSimulateFromLocalFilesWithPrincipalEvaluatesProtectedRoute(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
auth:
  strategies:
    user_jwt:
      type: oidc_jwt
      provider: main
      allowed_audiences: ["gateway"]
identity:
  providers:
    main:
      type: oidc
      issuer: "https://iam.example.com/realms/prod"
authorization:
  policies:
    orders_read:
      scopes_any: ["orders.read"]
      roles_any: ["orders.viewer"]
      tenants: ["acme"]
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    group: "ops"
    scopes: ["orders.read"]
    routes:
      - path: "/orders"
        method: GET
        requireAuth: true
        auth_strategy: "user_jwt"
        authorization_policy: "orders_read"
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	principal := &authcontext.Principal{
		Source:   "jwt",
		Subject:  "user-123",
		Issuer:   "https://iam.example.com/realms/prod",
		ClientID: "client-a",
		Audience: []string{"gateway"},
		Roles:    []string{"orders.viewer"},
		Groups:   []string{"ops"},
		Scopes:   []string{"orders.read"},
		Custom: map[string]string{
			"tenant": "acme",
		},
	}

	result, err := simulateFromLocalFilesWithPrincipal("/orders", "GET", nil, "", principal, "", false, configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFilesWithPrincipal returned error: %v", err)
	}
	if result.SamplePrincipal == nil || result.SamplePrincipal.Subject != "user-123" {
		t.Fatalf("expected sample principal summary, got %#v", result.SamplePrincipal)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	route := result.Routes[0]
	if route.AccessOutcome != "allowed" || route.AccessReason != "sample_principal_satisfies_route" {
		t.Fatalf("expected protected route to be allowed for sample principal, got %#v", route)
	}
	if route.AccessAudit == nil || !route.AccessAudit.Authenticated || route.AccessAudit.Principal == nil || route.AccessAudit.Principal.Subject != "user-123" || route.AccessAudit.Principal.Tenant != "acme" {
		t.Fatalf("expected route access audit with sample principal context, got %#v", route.AccessAudit)
	}
	if route.AccessAudit.Controls == nil || route.AccessAudit.Controls.StrategyName != "user_jwt" || route.AccessAudit.Controls.AuthorizationPolicy != "orders_read" {
		t.Fatalf("expected route access audit controls, got %#v", route.AccessAudit.Controls)
	}
}

func TestSimulateFromLocalFilesWithBearerTokenUsesClaimMap(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
auth:
  strategies:
    user_jwt:
      type: oidc_jwt
      provider: main
      claim_map: default
      allowed_audiences: ["gateway"]
identity:
  providers:
    main:
      type: oidc
      issuer: "https://iam.example.com/realms/prod"
  claim_maps:
    default:
      subject: "sub"
      roles: ["realm_access.roles"]
      groups: ["resource_access.iket.groups"]
      scopes: ["permissions"]
      tenant: ["tenant_id"]
authorization:
  policies:
    orders_read:
      roles_any: ["orders.viewer"]
      groups_any: ["ops"]
      scopes_any: ["orders.read"]
      tenants: ["acme"]
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    routes:
      - path: "/orders"
        method: GET
        auth_strategy: "user_jwt"
        authorization_policy: "orders_read"
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	token := testSimulateJWTToken(t, jwt.MapClaims{
		"sub":         "user-123",
		"iss":         "https://iam.example.com/realms/prod",
		"aud":         []string{"gateway"},
		"tenant_id":   "acme",
		"permissions": []string{"orders.read"},
		"realm_access": map[string]any{
			"roles": []string{"orders.viewer"},
		},
		"resource_access": map[string]any{
			"iket": map[string]any{
				"groups": []string{"ops"},
			},
		},
		"exp": time.Now().Add(time.Hour).Unix(),
	})

	result, err := simulateFromLocalFilesWithPrincipal("/orders", "GET", nil, "", nil, token, false, configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFilesWithPrincipal returned error: %v", err)
	}
	if result.SamplePrincipal == nil || result.SamplePrincipal.Subject != "user-123" || result.SamplePrincipal.Tenant != "acme" {
		t.Fatalf("expected derived principal summary, got %#v", result.SamplePrincipal)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	route := result.Routes[0]
	if route.AccessOutcome != "allowed" || route.AccessReason != "sample_principal_satisfies_route" {
		t.Fatalf("expected bearer-token-derived access success, got %#v", route)
	}
	if len(route.AccessNotes) == 0 || !strings.Contains(strings.Join(route.AccessNotes, " "), "without signature verification") {
		t.Fatalf("expected token-derived access note, got %#v", route.AccessNotes)
	}
	if route.AccessAudit == nil || !strings.Contains(strings.Join(route.AccessAudit.Notes, " "), "without signature verification") {
		t.Fatalf("expected token-derived note to be copied into access audit, got %#v", route.AccessAudit)
	}
}

func TestSimulateFromLocalFilesWithOpaqueBearerTokenUsesLiveIntrospection(t *testing.T) {
	root := t.TempDir()
	configPath := filepath.Join(root, "config.yaml")
	servicesPath := filepath.Join(root, "service.yaml")

	introspectionCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		introspectionCalls++
		if r.Method != http.MethodPost {
			t.Fatalf("expected POST introspection request, got %s", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Basic "+base64.StdEncoding.EncodeToString([]byte("simulate-client:super-secret")) {
			t.Fatalf("unexpected authorization header: %q", got)
		}
		if err := r.ParseForm(); err != nil {
			t.Fatalf("parse form: %v", err)
		}
		if got := r.Form.Get("token"); got != "opaque-token-123" {
			t.Fatalf("unexpected introspected token: %q", got)
		}
		if err := json.NewEncoder(w).Encode(map[string]any{
			"active":    true,
			"sub":       "svc-orders",
			"client_id": "simulate-client",
			"scope":     "orders.read",
			"tenant_id": "acme",
			"groups":    []string{"ops"},
			"roles":     []string{"orders.viewer"},
			"aud":       []string{"gateway"},
			"iss":       "https://iam.example.com/realms/prod",
		}); err != nil {
			t.Fatalf("encode introspection response: %v", err)
		}
	}))
	defer server.Close()

	configYAML := `server:
  port: 8080
security:
  tls:
    enabled: false
storage:
  mode: "file"
auth:
  strategies:
    service_token:
      type: oauth2_introspection
      provider: main
      claim_map: default
      allowed_audiences: ["gateway"]
identity:
  providers:
    main:
      type: oidc
      issuer: "https://iam.example.com/realms/prod"
      introspection_uri: "` + server.URL + `"
      client_id: "simulate-client"
      client_secret_ref: "literal:super-secret"
  claim_maps:
    default:
      subject: "sub"
      client_id: "client_id"
      tenant: ["tenant_id"]
      scopes: ["scope"]
      roles: ["roles"]
      groups: ["groups"]
authorization:
  policies:
    orders_read:
      roles_any: ["orders.viewer"]
      groups_any: ["ops"]
      scopes_any: ["orders.read"]
      tenants: ["acme"]
`
	serviceYAML := `version: 1
services:
  - name: "orders"
    host: "http://orders:8080"
    routes:
      - path: "/orders"
        method: GET
        auth_strategy: "service_token"
        authorization_policy: "orders_read"
        backend:
          - url_pattern: /orders
`
	if err := os.WriteFile(configPath, []byte(configYAML), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(servicesPath, []byte(serviceYAML), 0644); err != nil {
		t.Fatalf("write services: %v", err)
	}

	result, err := simulateFromLocalFilesWithPrincipal("/orders", "GET", nil, "", nil, "opaque-token-123", true, configPath, servicesPath)
	if err != nil {
		t.Fatalf("simulateFromLocalFilesWithPrincipal returned error: %v", err)
	}
	if introspectionCalls != 1 {
		t.Fatalf("expected one introspection call, got %d", introspectionCalls)
	}
	if result.SamplePrincipal == nil || result.SamplePrincipal.Source != "oauth2" || result.SamplePrincipal.Subject != "svc-orders" {
		t.Fatalf("expected live-introspected principal summary, got %#v", result.SamplePrincipal)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route, got %d", len(result.Routes))
	}
	route := result.Routes[0]
	if route.AccessOutcome != "allowed" || route.AccessReason != "sample_principal_satisfies_route" {
		t.Fatalf("expected opaque-token-derived access success, got %#v", route)
	}
	if len(route.AccessNotes) == 0 || !strings.Contains(strings.Join(route.AccessNotes, " "), "live oauth2 introspection") {
		t.Fatalf("expected live introspection access note, got %#v", route.AccessNotes)
	}
}

func TestPrintSimulationResultIncludesIdentityProjectionSummary(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			Routes: []simulateRouteDecision{{
				RouteName:                          "/orders",
				ServiceName:                        "orders",
				RoutePath:                          "/orders",
				RequestPath:                        "/orders",
				Matched:                            true,
				Selected:                           true,
				SpecificityScore:                   17,
				MatchReason:                        "selected",
				ProxiedPath:                        "/orders",
				Destination:                        "http://orders:8080",
				SelectedBackendIndex:               1,
				SelectedBackendHost:                "http://orders-v2:8080",
				SelectedBackendURLPattern:          "/v2/orders",
				SelectedBackendWeight:              3,
				SelectedBackendBucket:              2,
				SelectedBackendTotalWeight:         4,
				RuntimeBackendMode:                 "live_gateway_state",
				RuntimeBackendIndex:                1,
				RuntimeBackendHost:                 "http://orders-v2:8080",
				RuntimeBackendURLPattern:           "/v2/orders",
				RuntimeBackendWeight:               3,
				RuntimeBackendCircuitState:         "closed",
				Enabled:                            true,
				AvailableIdentityProjectionPresets: []string{"minimal_user", "tenant_only"},
				AppliedIdentityProjectionPresets: []gateway.RoutePolicyPresetStep{
					{Name: "minimal_user", Layer: "preset"},
				},
				AccessOutcome:      "denied",
				AccessReason:       "authentication_required_by_strategy",
				AccessStrategyName: "user_jwt",
				AccessStrategyType: "oidc_jwt",
				EffectiveIdentityProjection: map[string]interface{}{
					"SubjectHeader": "X-Iket-Subject",
				},
				IdentityProjectionFieldSources: map[string]string{
					"SubjectHeader": "preset:minimal_user",
				},
			}},
		}, false)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Identity projection:",
		"match_reason: selected",
		"specificity_score: 17",
		"selected_backend: #1 host=http://orders-v2:8080 weight=3 url_pattern=/v2/orders bucket=2/4",
		"runtime_backend: mode=live_gateway_state #1 host=http://orders-v2:8080 weight=3 url_pattern=/v2/orders circuit=closed",
		"Access evaluation:",
		"available_presets: minimal_user, tenant_only",
		"applied_presets: minimal_user (preset)",
		"SubjectHeader: X-Iket-Subject [preset:minimal_user]",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestPrintSimulationResultIncludesAccessEvaluation(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			Routes: []simulateRouteDecision{{
				RouteName:                 "/orders",
				ServiceName:               "orders",
				RoutePath:                 "/orders",
				RequestPath:               "/orders",
				Matched:                   true,
				Selected:                  true,
				SpecificityScore:          17,
				MatchReason:               "selected",
				ProxiedPath:               "/orders",
				Destination:               "http://orders:8080",
				Enabled:                   true,
				AccessOutcome:             "denied",
				AccessReason:              "authentication_required_by_strategy",
				AccessStrategyName:        "user_jwt",
				AccessStrategyType:        "oidc_jwt",
				AccessAuthorizationPolicy: "orders_read",
				AccessRequirements: []string{
					"authenticated principal satisfying auth_strategy user_jwt",
					"authorization policy orders_read",
				},
			}},
		}, false)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Access evaluation:",
		"outcome: denied",
		"reason: authentication_required_by_strategy",
		"strategy: user_jwt (oidc_jwt)",
		"authorization_policy: orders_read",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestPrintSimulationResultUsesGatewayAccessContractFallbacks(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			Routes: []simulateRouteDecision{{
				RoutePath:   "/orders",
				RequestPath: "/orders",
				Matched:     true,
				Selected:    true,
				Enabled:     true,
			}},
		}, false)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Access evaluation:",
		"outcome: " + gateway.RouteAccessOutcomeAllowed,
		"reason: " + gateway.RouteAccessReasonPublicRoute,
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestPrintSimulationResultIncludesSamplePrincipalSummary(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			SamplePrincipal: &simulatePrincipalSummary{
				Source:   "jwt",
				Subject:  "user-123",
				Issuer:   "https://iam.example.com/realms/prod",
				ClientID: "client-a",
				Tenant:   "acme",
				Scopes:   []string{"orders.read"},
			},
			Routes: []simulateRouteDecision{{
				RouteName:        "/orders",
				ServiceName:      "orders",
				RoutePath:        "/orders",
				RequestPath:      "/orders",
				Matched:          true,
				Selected:         true,
				SpecificityScore: 17,
				MatchReason:      "selected",
				ProxiedPath:      "/orders",
				Destination:      "http://orders:8080",
				Enabled:          true,
			}},
		}, false)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Sample principal:",
		"source=jwt",
		"subject=user-123",
		"tenant=acme",
		"scopes=orders.read",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func testSimulateJWTToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte("simulate-secret"))
	if err != nil {
		t.Fatalf("sign JWT: %v", err)
	}
	return signed
}

func TestPrintSimulationResultShowsBackendCandidatesWhenAllEnabled(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			Routes: []simulateRouteDecision{{
				RouteName:        "/orders",
				ServiceName:      "orders",
				RoutePath:        "/orders",
				RequestPath:      "/orders",
				Matched:          true,
				Selected:         true,
				SpecificityScore: 17,
				MatchReason:      "selected",
				ProxiedPath:      "/orders",
				Destination:      "http://orders:8080",
				Enabled:          true,
				BackendCandidates: []simulateBackendCandidate{
					{
						Mode:            "live_gateway_state",
						EvaluationOrder: 0,
						Index:           0,
						EffectiveHost:   "http://orders-v1:8080",
						URLPattern:      "/v1/orders",
						Weight:          1,
						CircuitState:    "open",
						Available:       false,
						Preferred:       true,
						Reason:          "circuit_open",
					},
					{
						Mode:            "live_gateway_state",
						EvaluationOrder: 1,
						Index:           1,
						EffectiveHost:   "http://orders-v2:8080",
						URLPattern:      "/v2/orders",
						Weight:          3,
						CircuitState:    "closed",
						Available:       true,
						Selected:        true,
						Reason:          "selected_runtime_fallback",
					},
				},
			}},
		}, true)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Backend candidates:",
		"1. mode=live_gateway_state index=0 host=http://orders-v1:8080 weight=1 url_pattern=/v1/orders circuit=open preferred=true reason=circuit_open",
		"2. mode=live_gateway_state index=1 host=http://orders-v2:8080 weight=3 url_pattern=/v2/orders circuit=closed selected=true reason=selected_runtime_fallback",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}

func TestPrintSimulationResultShowsClosestRoutesWhenNoneMatch(t *testing.T) {
	output := captureStdout(t, func() {
		err := printSimulationResult("/orders", "", simulateResponse{
			SampleMethod: "GET",
			SamplePath:   "/orders",
			Routes: []simulateRouteDecision{
				{
					RouteName:        "tenant-alpha",
					ServiceName:      "orders",
					RoutePath:        "/orders",
					RequestPath:      "/orders",
					SpecificityScore: 41,
					MatchReason:      "header_mismatch",
					Enabled:          true,
				},
				{
					RouteName:        "tenant-canary",
					ServiceName:      "orders",
					RoutePath:        "/orders",
					RequestPath:      "/orders",
					SpecificityScore: 30,
					MatchReason:      "rollout_gate_mismatch",
					Enabled:          true,
				},
			},
		}, false)
		if err != nil {
			t.Fatalf("printSimulationResult returned error: %v", err)
		}
	})

	for _, expected := range []string{
		"Result: no route matched this request.",
		"Closest evaluated routes:",
		"tenant-alpha [orders] -> /orders (header_mismatch, score=41)",
		"tenant-canary [orders] -> /orders (rollout_gate_mismatch, score=30)",
	} {
		if !strings.Contains(output, expected) {
			t.Fatalf("expected output to contain %q, got:\n%s", expected, output)
		}
	}
}
