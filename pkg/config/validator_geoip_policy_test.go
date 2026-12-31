package config

import (
	"strings"
	"testing"
)

func TestServicesConfigRuleRejectsGeoIPPolicyWhenGeoIPDisabled(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			AllowedCountries: []string{"ID"},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})
	cfg.Security.GeoIP.Enabled = false

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "geoIPPolicy") {
		t.Fatalf("expected geoIPPolicy validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGeoIPPolicyEmptyValue(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			AllowedCountries: []string{"ID", ""},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "geoIPPolicy.allowedCountries") {
		t.Fatalf("expected geoIPPolicy allowedCountries validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGeoIPPolicyAllowDenyOverlap(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			AllowedASNs: []string{"17974"},
			DeniedASNs:  []string{"17974"},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "geoIPPolicy.allowedASNs") {
		t.Fatalf("expected geoIPPolicy overlap validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsInvalidGeoIPPolicyMode(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			Mode:             "observe",
			AllowedCountries: []string{"ID"},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "geoIPPolicy.mode") {
		t.Fatalf("expected geoIPPolicy mode validation error, got %v", err)
	}
}

func TestServicesConfigRuleRejectsGeoIPPolicyModeWithoutCondition(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			Mode: GeoIPPolicyModeAudit,
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "requires at least one geoIP condition") {
		t.Fatalf("expected geoIPPolicy mode condition validation error, got %v", err)
	}
}

func TestServicesConfigRuleAllowsGeoIPPolicy(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			AllowedCountries: []string{"ID", "SG"},
			DeniedASNs:       []string{"64512"},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected geoIPPolicy config to validate, got %v", err)
	}
}

func TestServicesConfigRuleAllowsGeoIPPolicyAuditMode(t *testing.T) {
	cfg := validGeoIPPolicyConfig(RouterConfig{
		Path:    "/orders",
		Methods: []string{"GET"},
		GeoIPPolicy: &GeoIPPolicyConfig{
			Mode:             GeoIPPolicyModeAudit,
			AllowedCountries: []string{"ID", "SG"},
		},
		Backends: []Backend{{URLPattern: "/orders"}},
	})

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected geoIPPolicy audit config to validate, got %v", err)
	}
}

func validGeoIPPolicyConfig(route RouterConfig) *Config {
	return &Config{
		Server: ServerConfig{Port: 8080},
		Security: SecurityConfig{
			GeoIP: GeoIPConfig{
				Enabled:  true,
				Provider: GeoIPProviderTrustedHeaders,
			},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name:   "orders",
				Host:   "http://orders.internal",
				Routes: []RouterConfig{route},
			}},
		}},
	}
}
