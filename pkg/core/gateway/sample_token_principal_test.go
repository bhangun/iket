package gateway

import (
	"testing"

	"github.com/bhangun/iket/pkg/config"
)

func TestSamplePrincipalSourceUsesRouteAuthStrategyRuntime(t *testing.T) {
	cfg := sampleAuthStrategyConfig()

	tests := []struct {
		name       string
		strategy   string
		wantSource string
	}{
		{name: "oidc_jwt", strategy: "jwt", wantSource: principalSourceJWT},
		{name: "oauth2_introspection", strategy: "oauth2", wantSource: principalSourceOAuth2},
		{name: "api_key", strategy: "api-key", wantSource: principalSourceAPIKey},
		{name: "mtls", strategy: "mtls", wantSource: principalSourceMTLS},
		{name: "ldap_bind", strategy: "ldap", wantSource: principalSourceLDAP},
		{name: "anonymous falls back to jwt simulation source", strategy: "anonymous", wantSource: principalSourceJWT},
	}

	for _, tt := range tests {
		got := samplePrincipalSourceForRoute(cfg, config.RouterConfig{AuthStrategy: tt.strategy})
		if got != tt.wantSource {
			t.Fatalf("%s: expected source %q, got %q", tt.name, tt.wantSource, got)
		}
	}
}

func TestSampleOpaquePrincipalSourceUsesRouteAuthStrategyRuntimeEligibility(t *testing.T) {
	cfg := sampleAuthStrategyConfig()

	tests := []struct {
		name       string
		strategy   string
		wantSource string
	}{
		{name: "oidc_jwt", strategy: "jwt", wantSource: principalSourceJWT},
		{name: "oauth2_introspection", strategy: "oauth2", wantSource: principalSourceOAuth2},
		{name: "api_key", strategy: "api-key"},
		{name: "mtls", strategy: "mtls"},
		{name: "ldap_bind", strategy: "ldap"},
		{name: "anonymous", strategy: "anonymous"},
	}

	for _, tt := range tests {
		got := sampleOpaquePrincipalSourceForRoute(cfg, config.RouterConfig{AuthStrategy: tt.strategy})
		if got != tt.wantSource {
			t.Fatalf("%s: expected source %q, got %q", tt.name, tt.wantSource, got)
		}
	}
}

func TestSamplePrincipalSourceUsesAuthPluginCatalog(t *testing.T) {
	tests := []struct {
		name       string
		authPlugin string
		wantSource string
	}{
		{name: "jwt", authPlugin: "jwt", wantSource: principalSourceJWT},
		{name: "oauth2", authPlugin: "oauth2", wantSource: principalSourceOAuth2},
		{name: "api key alias", authPlugin: "api_key", wantSource: principalSourceAPIKey},
		{name: "mtls", authPlugin: "mtls", wantSource: principalSourceMTLS},
		{name: "basic auth bearer simulation falls back to jwt", authPlugin: "basic_auth", wantSource: principalSourceJWT},
		{name: "custom plugin bearer simulation falls back to jwt", authPlugin: "custom-plugin", wantSource: principalSourceJWT},
	}

	for _, tt := range tests {
		got := samplePrincipalSourceForRoute(&config.Config{}, config.RouterConfig{AuthPlugin: tt.authPlugin})
		if got != tt.wantSource {
			t.Fatalf("%s: expected source %q, got %q", tt.name, tt.wantSource, got)
		}
	}
}

func TestSampleOpaquePrincipalSourceUsesAuthPluginCatalog(t *testing.T) {
	tests := []struct {
		name       string
		authPlugin string
		wantSource string
	}{
		{name: "jwt", authPlugin: "jwt", wantSource: principalSourceJWT},
		{name: "oauth2", authPlugin: "oauth2", wantSource: principalSourceOAuth2},
		{name: "api key has no opaque bearer simulation", authPlugin: "api_key"},
		{name: "mtls has no opaque bearer simulation", authPlugin: "mtls"},
		{name: "custom plugin has no opaque bearer simulation", authPlugin: "custom-plugin"},
	}

	for _, tt := range tests {
		got := sampleOpaquePrincipalSourceForRoute(&config.Config{}, config.RouterConfig{AuthPlugin: tt.authPlugin})
		if got != tt.wantSource {
			t.Fatalf("%s: expected source %q, got %q", tt.name, tt.wantSource, got)
		}
	}
}

func sampleAuthStrategyConfig() *config.Config {
	return &config.Config{
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"anonymous": {Type: config.AuthStrategyTypeAnonymous},
				"api-key":   {Type: config.AuthStrategyTypeAPIKey},
				"jwt":       {Type: config.AuthStrategyTypeOIDCJWT},
				"ldap":      {Type: config.AuthStrategyTypeLDAPBind},
				"mtls":      {Type: config.AuthStrategyTypeMTLS},
				"oauth2":    {Type: config.AuthStrategyTypeOAuth2Introspection},
			},
		},
	}
}
