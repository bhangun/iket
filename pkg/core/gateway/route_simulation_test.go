package gateway

import (
	"net/http"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestExplainRouteSimulationBuildsRouteDecisionContract(t *testing.T) {
	cfg := &config.Config{
		Authorization: config.AuthorizationConfig{
			Policies: map[string]config.AuthorizationPolicyConfig{
				"orders_read": {ScopesAny: []string{"orders.read"}},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []config.RouterConfig{{
					Name:                     "orders-list",
					Path:                     "/orders",
					Methods:                  []string{http.MethodGet},
					RequireAuth:              true,
					AuthorizationPolicy:      "orders_read",
					IdentityProjectionPreset: "minimal_user",
					Backends: []config.Backend{{
						URLPattern: "/v1/orders",
					}},
				}},
			}},
		}},
	}
	principal := &authcontext.Principal{
		Source:  principalSourceJWT,
		Subject: "user-123",
		Scopes:  []string{"orders.read"},
	}

	result, err := ExplainRouteSimulation(cfg, RouteSimulationOptions{
		Method:    http.MethodGet,
		Path:      "/orders",
		Principal: principal,
	})
	if err != nil {
		t.Fatalf("ExplainRouteSimulation returned error: %v", err)
	}
	if result.SampleMethod != http.MethodGet || result.SamplePath != "/orders" {
		t.Fatalf("unexpected simulation sample metadata: %+v", result)
	}
	if result.SamplePrincipal == nil || result.SamplePrincipal.Subject != "user-123" {
		t.Fatalf("expected sample principal summary, got %+v", result.SamplePrincipal)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route decision, got %+v", result.Routes)
	}

	route := result.Routes[0]
	if !route.Matched || !route.Selected || route.MatchReason != "selected" {
		t.Fatalf("expected selected matched route, got %+v", route)
	}
	if route.ProxiedPath != "/v1/orders" {
		t.Fatalf("expected proxied path /v1/orders, got %q", route.ProxiedPath)
	}
	if route.AccessOutcome != RouteAccessOutcomeAllowed || route.AccessReason != RouteAccessReasonSamplePrincipalSatisfiesRoute {
		t.Fatalf("expected allowed access explanation, got %+v", route)
	}
	if route.AccessAudit == nil || !route.AccessAudit.Authenticated {
		t.Fatalf("expected authenticated access audit, got %+v", route.AccessAudit)
	}
	if len(route.AvailableIdentityProjectionPresets) == 0 || len(route.EffectiveIdentityProjection) == 0 {
		t.Fatalf("expected identity projection inspection, got %+v", route)
	}
	if route.PolicyInspection.RoutePath != "/orders" || route.PolicyInspection.Method != http.MethodGet {
		t.Fatalf("expected internal policy inspection to be retained, got %+v", route.PolicyInspection)
	}
	if route.Route.Path != "/orders" {
		t.Fatalf("expected internal route to be retained for callers, got %+v", route.Route)
	}
}

func TestExplainRouteSimulationCanExposeConfigRuntimeBackend(t *testing.T) {
	cfg := &config.Config{
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders-default:8080",
				Routes: []config.RouterConfig{{
					Path:    "/orders",
					Methods: []string{http.MethodGet},
					Backends: []config.Backend{
						{Host: "http://orders-v1:8080", URLPattern: "/v1/orders", Weight: 1},
						{Host: "http://orders-v2:8080", URLPattern: "/v2/orders", Weight: 3},
					},
				}},
			}},
		}},
	}

	result, err := ExplainRouteSimulation(cfg, RouteSimulationOptions{
		Method:                http.MethodGet,
		Path:                  "/orders",
		BucketKey:             "sticky-client",
		ConfigRuntimeBackends: true,
	})
	if err != nil {
		t.Fatalf("ExplainRouteSimulation returned error: %v", err)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route decision, got %+v", result.Routes)
	}
	route := result.Routes[0]
	if route.SelectedBackendTotalWeight != 4 || route.SelectedBackendHost == "" {
		t.Fatalf("expected selected backend summary, got %+v", route)
	}
	if route.RuntimeBackendMode != "config_only" || route.RuntimeBackendHost != route.SelectedBackendHost {
		t.Fatalf("expected config runtime backend summary, got %+v", route)
	}
	if len(route.BackendCandidates) != 2 {
		t.Fatalf("expected backend candidates, got %+v", route.BackendCandidates)
	}
	selected := route.SelectedBackendCandidate()
	if selected == nil || !selected.Selected || selected.Reason != "selected_config" {
		t.Fatalf("expected selected backend candidate helper, got %+v", selected)
	}
}

func TestExplainRouteSimulationSupportsRouteSpecificPrincipal(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"main_jwt": {Type: "oidc_jwt"},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []config.RouterConfig{{
					Path:         "/orders",
					Methods:      []string{http.MethodGet},
					RequireAuth:  true,
					AuthStrategy: "main_jwt",
				}},
			}},
		}},
	}
	principal := &authcontext.Principal{Subject: "user-123"}

	result, err := ExplainRouteSimulation(cfg, RouteSimulationOptions{
		Method:    http.MethodGet,
		Path:      "/orders",
		Principal: principal,
		PrincipalForRoute: func(route config.RouterConfig, principal *authcontext.Principal) *authcontext.Principal {
			adjusted := *principal
			adjusted.Source = principalSourceJWT
			return &adjusted
		},
	})
	if err != nil {
		t.Fatalf("ExplainRouteSimulation returned error: %v", err)
	}
	if len(result.Routes) != 1 {
		t.Fatalf("expected one route decision, got %+v", result.Routes)
	}
	if result.SamplePrincipal == nil || result.SamplePrincipal.Source != "" {
		t.Fatalf("expected sample principal summary to preserve original input, got %+v", result.SamplePrincipal)
	}
	route := result.Routes[0]
	if route.AccessOutcome != RouteAccessOutcomeAllowed {
		t.Fatalf("expected route-specific principal to satisfy auth strategy, got %+v", route)
	}
}
