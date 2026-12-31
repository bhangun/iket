package compiler

import (
	"fmt"
	"testing"
	"time"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/backendpool"
	"github.com/bhangun/iket/pkg/core/provider"
)

func TestCompileBackendsPreservesStableIDsAndWeights(t *testing.T) {
	service := config.Service{Name: "catalog", Host: "http://fallback.internal"}
	route := config.RouterConfig{Backends: []config.Backend{
		{ID: "catalog-a", Host: "http://a.internal", Weight: 3},
		{ID: "catalog-b", Host: "http://b.internal", Weight: 1},
	}}
	got, err := compileBackends(service, route, "catalog:/items")
	if err != nil { t.Fatal(err) }
	if len(got) != 2 { t.Fatalf("got %d backends, want 2", len(got)) }
	if got[0].ID != "catalog-a" || got[0].Endpoint != "http://a.internal" || got[0].Weight != 3 {
		t.Fatalf("unexpected first backend: %#v", got[0])
	}
	if got[1].ID != "catalog-b" || got[1].Endpoint != "http://b.internal" || got[1].Weight != 1 {
		t.Fatalf("unexpected second backend: %#v", got[1])
	}
}

func TestCompileBackendsUsesLegacySingleBackendFallback(t *testing.T) {
	service := config.Service{Name: "catalog", Host: "http://catalog.internal"}
	route := config.RouterConfig{Backends: []config.Backend{{Weight: 0}}}
	got, err := compileBackends(service, route, "catalog:/items")
	if err != nil { t.Fatal(err) }
	if len(got) != 1 || got[0].ID != "catalog:/items:backend:0" || got[0].Endpoint != service.Host || got[0].Weight != 1 {
		t.Fatalf("unexpected compatibility backend: %#v", got)
	}
}

func TestCompileBackendsRejectsUnstableMultiBackendConfiguration(t *testing.T) {
	service := config.Service{Name: "catalog"}
	route := config.RouterConfig{Backends: []config.Backend{
		{Host: "http://a.internal"},
		{ID: "catalog-b", Host: "http://b.internal"},
	}}
	if _, err := compileBackends(service, route, "catalog:/items"); err == nil {
		t.Fatal("expected missing stable backend ID to be rejected")
	}
}

func TestCompileBackendsRejectsDuplicateIDsAndMissingEndpoints(t *testing.T) {
	tests := []struct {
		name string
		route config.RouterConfig
	}{
		{name: "duplicate IDs", route: config.RouterConfig{Backends: []config.Backend{
			{ID: "same", Host: "http://a.internal"}, {ID: "same", Host: "http://b.internal"},
		}}},
		{name: "missing endpoint", route: config.RouterConfig{Backends: []config.Backend{
			{ID: "backend-a"},
		}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := compileBackends(config.Service{}, tt.route, "route"); err == nil {
				t.Fatal("expected invalid backend configuration to be rejected")
			}
		})
	}
}

func TestCompileBackendsRejectsNegativeWeight(t *testing.T) {
	route := config.RouterConfig{Backends: []config.Backend{{
		ID: "catalog-a", Host: "http://a.internal", Weight: -1,
	}}}
	if _, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items"); err == nil {
		t.Fatal("expected negative backend weight to be rejected")
	}
}

func TestRoutesEqualDetectsBackendConfigurationChanges(t *testing.T) {
	compiler := &Compiler{}
	base := &CompiledRoute{
		Path: "/items", Upstream: "http://catalog.internal",
		Backends: []backendpool.Backend{{ID: "catalog-a", Endpoint: "http://a.internal", Weight: 1}},
	}
	changed := &CompiledRoute{
		Path: "/items", Upstream: "http://catalog.internal",
		Backends: []backendpool.Backend{{ID: "catalog-a", Endpoint: "http://a.internal", Weight: 2}},
	}
	if compiler.routesEqual(base, changed) {
		t.Fatal("backend weight change must be detected during configuration reload")
	}
}

func TestCompileBackendsRejectsOversizedCandidateSet(t *testing.T) {
	backends := make([]config.Backend, backendpool.MaxBackendCandidates+1)
	for i := range backends {
		backends[i] = config.Backend{
			ID: fmt.Sprintf("backend-%d", i),
			Host: fmt.Sprintf("http://backend-%d.internal", i),
		}
	}
	route := config.RouterConfig{Backends: backends}
	if _, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items"); err == nil {
		t.Fatalf("expected more than %d backend candidates to be rejected", backendpool.MaxBackendCandidates)
	}
}

func TestRouteValidatorRejectsBackendIDReusedForDifferentEndpoint(t *testing.T) {
	snapshot := &provider.ConfigSnapshot{
		Version: "v1",
		Services: []config.ServiceConfig{
			{Services: []config.Service{{
				Name: "catalog", Host: "http://catalog.internal",
				Routes: []config.RouterConfig{{Path: "/items", Methods: []string{"GET"}, Backends: []config.Backend{{
					ID: "shared-primary", Host: "http://catalog-a.internal",
				}}}},
			}}},
			{Services: []config.Service{{
				Name: "orders", Host: "http://orders.internal",
				Routes: []config.RouterConfig{{Path: "/orders", Methods: []string{"GET"}, Backends: []config.Backend{{
					ID: "shared-primary", Host: "http://orders-a.internal",
				}}}},
			}}},
		},
	}
	if err := (&RouteValidator{}).Validate(snapshot); err == nil {
		t.Fatal("expected backend ID reused for a different endpoint to be rejected")
	}
}

func TestRouteValidatorAllowsBackendIDSharedForSameEndpoint(t *testing.T) {
	snapshot := &provider.ConfigSnapshot{
		Version: "v1",
		Services: []config.ServiceConfig{
			{Services: []config.Service{{
				Name: "catalog", Host: "http://catalog.internal",
				Routes: []config.RouterConfig{{Path: "/items", Methods: []string{"GET"}, Backends: []config.Backend{{
					ID: "shared-primary", Host: "http://catalog-a.internal",
				}}}},
			}}},
			{Services: []config.Service{{
				Name: "catalog-admin", Host: "http://catalog-admin.internal",
				Routes: []config.RouterConfig{{Path: "/admin/items", Methods: []string{"GET"}, Backends: []config.Backend{{
					ID: "shared-primary", Host: "http://catalog-a.internal",
				}}}},
			}}},
		},
	}
	if err := (&RouteValidator{}).Validate(snapshot); err != nil {
		t.Fatalf("same backend identity and endpoint should be shareable across routes: %v", err)
	}
}

func TestCompileBackendsPreservesHealthPolicyOverrides(t *testing.T) {
	route := config.RouterConfig{Backends: []config.Backend{{
		ID: "primary", Host: "http://primary.internal", Weight: 2,
		FailureThreshold: 7, Cooldown: "45s", HalfOpenMaxRequests: 3,
		RecoverySuccessThreshold: 4,
	}}}
	got, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items")
	if err != nil { t.Fatalf("compileBackends: %v", err) }
	if len(got) != 1 || got[0].HealthPolicy == nil { t.Fatalf("compiled policy missing: %#v", got) }
	p := got[0].HealthPolicy
	if p.FailureThreshold == nil || *p.FailureThreshold != 7 ||
		p.Cooldown == nil || *p.Cooldown != 45*time.Second ||
		p.HalfOpenMaxRequests == nil || *p.HalfOpenMaxRequests != 3 ||
		p.RecoverySuccessThreshold == nil || *p.RecoverySuccessThreshold != 4 {
		t.Fatalf("unexpected compiled health policy: %#v", p)
	}
}

func TestCompileBackendsRejectsInvalidHealthPolicyDuration(t *testing.T) {
	route := config.RouterConfig{Backends: []config.Backend{{ID: "primary", Host: "http://primary.internal", Cooldown: "not-a-duration"}}}
	if _, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items"); err == nil {
		t.Fatal("expected invalid backend cooldown to be rejected")
	}
}

func TestCompileBackendsLeavesUnspecifiedHealthPolicyInherited(t *testing.T) {
	route := config.RouterConfig{Backends: []config.Backend{{ID: "primary", Host: "http://primary.internal"}}}
	got, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items")
	if err != nil { t.Fatalf("compileBackends: %v", err) }
	if got[0].HealthPolicy != nil { t.Fatalf("unspecified health policy should inherit defaults, got %#v", got[0].HealthPolicy) }
}
func TestCompileBackendsCompilesActiveHealthCheckDefaults(t *testing.T) {
	route := config.RouterConfig{Backends: []config.Backend{{
		ID: "primary", Host: "http://primary.internal",
		HealthCheckPath: "/readyz",
	}}}
	got, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items")
	if err != nil { t.Fatalf("compileBackends: %v", err) }
	if got[0].HealthCheck == nil || got[0].HealthCheck.Path != "/readyz" ||
		got[0].HealthCheck.Interval != 10*time.Second || got[0].HealthCheck.Timeout != 2*time.Second {
		t.Fatalf("unexpected active health check config: %#v", got[0].HealthCheck)
	}
}

func TestCompileBackendsValidatesActiveHealthCheckSettings(t *testing.T) {
	tests := []struct {
		name string
		backend config.Backend
	}{
		{name: "interval without path", backend: config.Backend{ID: "primary", Host: "http://primary.internal", HealthInterval: "5s"}},
		{name: "non-origin path", backend: config.Backend{ID: "primary", Host: "http://primary.internal", HealthCheckPath: "https://evil.example/readyz"}},
		{name: "query string", backend: config.Backend{ID: "primary", Host: "http://primary.internal", HealthCheckPath: "/readyz?token=x"}},
		{name: "interval below minimum", backend: config.Backend{ID: "primary", Host: "http://primary.internal", HealthCheckPath: "/readyz", HealthInterval: "500ms"}},
		{name: "timeout not below interval", backend: config.Backend{ID: "primary", Host: "http://primary.internal", HealthCheckPath: "/readyz", HealthInterval: "5s", HealthTimeout: "5s"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			route := config.RouterConfig{Backends: []config.Backend{test.backend}}
			if _, err := compileBackends(config.Service{Host: "http://fallback.internal"}, route, "catalog:/items"); err == nil {
				t.Fatal("expected invalid active health check configuration to be rejected")
			}
		})
	}
}


func TestRouteValidatorRejectsConflictingSharedBackendHealthChecks(t *testing.T) {
	snapshot := &provider.ConfigSnapshot{
		Version: "v1",
		Services: []config.ServiceConfig{
			{Services: []config.Service{{
				Name: "catalog", Host: "http://catalog.internal",
				Routes: []config.RouterConfig{{
					Path: "/items", Methods: []string{"GET"},
					Backends: []config.Backend{{ID: "shared-primary", Host: "http://catalog-a.internal", HealthCheckPath: "/readyz"}},
				}},
			}}},
			{Services: []config.Service{{
				Name: "catalog-admin", Host: "http://catalog-admin.internal",
				Routes: []config.RouterConfig{{
					Path: "/admin/items", Methods: []string{"GET"},
					Backends: []config.Backend{{ID: "shared-primary", Host: "http://catalog-a.internal", HealthCheckPath: "/healthz"}},
				}},
			}}},
		},
	}
	if err := (&RouteValidator{}).Validate(snapshot); err == nil {
		t.Fatal("expected shared backend ID with conflicting probe definitions to be rejected")
	}
}
