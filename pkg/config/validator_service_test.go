package config

import (
	"strings"
	"testing"
)

func TestServicesConfigRuleRejectsInvalidHost(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:prod:8080",
				Routes: []RouterConfig{{
					Path:    "/auth/{rest:.*}",
					Method:  "GET",
					Enabled: NewBool(true),
					Backends: []Backend{
						{URLPattern: "/api/{rest:.*}"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "host") {
		t.Fatalf("expected invalid host error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsRestPatternWithoutRouteVar(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:      "/auth/profile",
					Method:    "GET",
					StripPath: true,
					Enabled:   NewBool(true),
					Backends: []Backend{
						{URLPattern: "/api/{rest:.*}"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "{rest}") {
		t.Fatalf("expected rest variable validation error, got %v", err)
	}
}

func TestGetAllRoutesFromServicesAppliesBasePath(t *testing.T) {
	cfg := &Config{
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name:     "identity",
				Host:     "http://identity:8080",
				BasePath: "/{realm}/auth",
				Routes: []RouterConfig{{
					Path:   "/login",
					Method: "POST",
				}},
			}},
		}},
	}

	routes := cfg.GetAllRoutesFromServices(nil)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if routes[0].Path != "/{realm}/auth/login" {
		t.Fatalf("expected prefixed route path, got %s", routes[0].Path)
	}
	if len(routes[0].Methods) != 1 || routes[0].Methods[0] != "POST" {
		t.Fatalf("expected normalized POST methods, got %#v", routes[0].Methods)
	}
}

func TestGetAllRoutesFromServicesMergesGlobalServiceAndRouteAIPresets(t *testing.T) {
	cfg := &Config{
		AIPolicyPresets: map[string]AIPolicyPreset{
			"shared": {AllowedModels: []string{"gpt-4.1-mini"}},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				AIPolicyPresets: map[string]AIPolicyPreset{
					"shared": {AllowedModels: []string{"gpt-4.1"}},
					"svc":    {AllowedToolNames: []string{"web_search"}},
				},
				Routes: []RouterConfig{{
					Path:   "/login",
					Method: "POST",
					AIPolicyPresets: map[string]AIPolicyPreset{
						"shared": {RequiredRequestHeaders: []string{"X-Agent-Session"}},
					},
				}},
			}},
		}},
	}

	routes := cfg.GetAllRoutesFromServices(nil)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if len(routes[0].AIPolicyPresets) != 2 {
		t.Fatalf("expected merged preset catalog, got %#v", routes[0].AIPolicyPresets)
	}
	if got := routes[0].AIPolicyPresets["shared"].RequiredRequestHeaders; len(got) != 1 || got[0] != "X-Agent-Session" {
		t.Fatalf("expected route-level preset to win, got %#v", routes[0].AIPolicyPresets["shared"])
	}
	if got := routes[0].AIPolicyPresets["svc"].AllowedToolNames; len(got) != 1 || got[0] != "web_search" {
		t.Fatalf("expected service-level preset to remain available, got %#v", routes[0].AIPolicyPresets["svc"])
	}
}

func TestGetAllRoutesFromServicesMergesGlobalServiceAndRouteIdentityProjectionPresets(t *testing.T) {
	cfg := &Config{
		IdentityProjectionPresets: map[string]IdentityProjectionPreset{
			"shared":       {SubjectHeader: "X-Global-Subject"},
			"minimal_user": {SubjectHeader: "X-Global-Override-Subject"},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				IdentityProjectionPresets: map[string]IdentityProjectionPreset{
					"shared": {TenantHeader: "X-Service-Tenant"},
					"svc":    {ScopesHeader: "X-Service-Scopes"},
				},
				Routes: []RouterConfig{{
					Path:   "/login",
					Method: "POST",
					IdentityProjectionPresets: map[string]IdentityProjectionPreset{
						"shared": {RolesHeader: "X-Route-Roles"},
					},
				}},
			}},
		}},
	}

	routes := cfg.GetAllRoutesFromServices(nil)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if got := routes[0].IdentityProjectionPresets["shared"]; got.RolesHeader != "X-Route-Roles" {
		t.Fatalf("expected route-level identity projection preset to win, got %#v", got)
	}
	if got := routes[0].IdentityProjectionPresets["svc"]; got.ScopesHeader != "X-Service-Scopes" {
		t.Fatalf("expected service-level identity projection preset to remain available, got %#v", got)
	}
	if got := routes[0].IdentityProjectionPresets["minimal_user"]; got.SubjectHeader != "X-Global-Override-Subject" {
		t.Fatalf("expected configured minimal_user preset to override built-in, got %#v", got)
	}
}

func TestGetAllRoutesFromServicesIncludesBuiltinIdentityProjectionPresets(t *testing.T) {
	cfg := &Config{
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:   "/login",
					Method: "POST",
				}},
			}},
		}},
	}

	routes := cfg.GetAllRoutesFromServices(nil)
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if got := routes[0].IdentityProjectionPresets["minimal_user"]; got.SubjectHeader != "X-Iket-Subject" || got.ClientIDHeader != "X-Iket-Client-ID" {
		t.Fatalf("expected built-in minimal_user preset to be present, got %#v", got)
	}
	if got := routes[0].IdentityProjectionPresets["tenant_only"]; got.TenantHeader != "X-Iket-Tenant" {
		t.Fatalf("expected built-in tenant_only preset to be present, got %#v", got)
	}
}

func TestServicesConfigRuleRejectsInvalidBackendHost(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:    "/auth/{rest:.*}",
					Methods: []string{"GET"},
					Backends: []Backend{
						{URLPattern: "/api/{rest:.*}", Host: "ftp://bad.example.com"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".backend[0].host") {
		t.Fatalf("expected backend host validation error, got %v", err)
	}
}
