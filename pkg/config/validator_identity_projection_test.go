package config

import (
	"strings"
	"testing"
)

func TestServicesConfigRuleRejectsIdentityProjectionWithoutAuth(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:    "/auth",
					Methods: []string{"GET"},
					IdentityProjection: &IdentityProjectionConfig{
						SubjectHeader: "X-Iket-Subject",
					},
					Backends: []Backend{
						{URLPattern: "/auth"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".identityProjection") {
		t.Fatalf("expected identityProjection auth validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidIdentityProjectionHeader(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:        "/auth",
					Methods:     []string{"GET"},
					RequireAuth: true,
					IdentityProjection: &IdentityProjectionConfig{
						SubjectHeader: "X Bad",
					},
					Backends: []Backend{
						{URLPattern: "/auth"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".identityProjection.subjectHeader") {
		t.Fatalf("expected identityProjection header validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsIdentityProjection(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:        "/auth",
					Methods:     []string{"GET"},
					RequireAuth: true,
					IdentityProjection: &IdentityProjectionConfig{
						SubjectHeader: "X-Iket-Subject",
						ScopesHeader:  "X-Iket-Scopes",
						AttributeHeaders: map[string]string{
							"region": "X-Iket-Region",
						},
					},
					Backends: []Backend{
						{URLPattern: "/auth"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected identityProjection to validate, got %v", err)
	}
}

func TestServicesConfigRuleRejectsUnknownIdentityProjectionPreset(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:                     "/auth",
					Methods:                  []string{"GET"},
					RequireAuth:              true,
					IdentityProjectionPreset: "missing",
					Backends: []Backend{
						{URLPattern: "/auth"},
					},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), ".identityProjectionPreset") {
		t.Fatalf("expected identityProjectionPreset validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsIdentityProjectionPresetChain(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		IdentityProjectionPresets: map[string]IdentityProjectionPreset{
			"base": {SubjectHeader: "X-Iket-Subject"},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "identity",
				Host: "http://identity:8080",
				Routes: []RouterConfig{{
					Path:                          "/auth",
					Methods:                       []string{"GET"},
					RequireAuth:                   true,
					IdentityProjectionPresetChain: []string{"base"},
					Backends: []Backend{
						{URLPattern: "/auth"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected identityProjection preset chain to validate, got %v", err)
	}
}

func TestServicesConfigRuleAllowsBuiltinIdentityProjectionPreset(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []RouterConfig{{
					Path:                     "/orders",
					Method:                   "GET",
					RequireAuth:              true,
					IdentityProjectionPreset: "minimal_user",
					Backends: []Backend{
						{URLPattern: "/"},
					},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected built-in identity projection preset to validate, got %v", err)
	}
}
