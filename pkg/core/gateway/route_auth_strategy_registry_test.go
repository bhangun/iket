package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestRouteAuthStrategyRuntimeDescribesKnownStrategies(t *testing.T) {
	tests := []struct {
		strategyType              string
		principalSource           string
		anonymous                 bool
		directAuth                bool
		acceptsOpaqueBearerSample bool
	}{
		{strategyType: config.AuthStrategyTypeAnonymous, anonymous: true},
		{strategyType: config.AuthStrategyTypeAPIKey, principalSource: principalSourceAPIKey},
		{strategyType: config.AuthStrategyTypeMTLS, principalSource: principalSourceMTLS},
		{strategyType: config.AuthStrategyTypeOIDCJWT, principalSource: principalSourceJWT, directAuth: true, acceptsOpaqueBearerSample: true},
		{strategyType: config.AuthStrategyTypeOAuth2Introspection, principalSource: principalSourceOAuth2, directAuth: true, acceptsOpaqueBearerSample: true},
		{strategyType: config.AuthStrategyTypeLDAPBind, principalSource: principalSourceLDAP, directAuth: true},
	}

	gw := &Gateway{}
	for _, tt := range tests {
		runtime, ok := routeAuthStrategyRuntimeFor(tt.strategyType)
		if !ok {
			t.Fatalf("expected runtime descriptor for %s", tt.strategyType)
		}
		if runtime.PrincipalSource != tt.principalSource || runtime.Anonymous != tt.anonymous {
			t.Fatalf("unexpected runtime descriptor for %s: %+v", tt.strategyType, runtime)
		}
		if runtime.AcceptsOpaqueBearerSample != tt.acceptsOpaqueBearerSample {
			t.Fatalf("expected acceptsOpaqueBearerSample=%v for %s, got %v", tt.acceptsOpaqueBearerSample, tt.strategyType, runtime.AcceptsOpaqueBearerSample)
		}
		if got := gw.routeAuthStrategyAuthenticator(tt.strategyType) != nil; got != tt.directAuth {
			t.Fatalf("expected directAuth=%v for %s, got %v", tt.directAuth, tt.strategyType, got)
		}
	}
}

func TestRouteAuthStrategyRuntimeCoversConfigStrategyTypes(t *testing.T) {
	for _, strategyType := range config.KnownAuthStrategyTypes() {
		if _, ok := routeAuthStrategyRuntimeFor(strategyType); !ok {
			t.Fatalf("expected gateway runtime descriptor for config auth strategy type %s", strategyType)
		}
	}
}

func TestRouteAuthStrategyRuntimeRejectsUnknownStrategy(t *testing.T) {
	gw := &Gateway{}
	if _, ok := routeAuthStrategyRuntimeFor("missing"); ok {
		t.Fatalf("expected missing strategy runtime to be unknown")
	}
	if authenticator := gw.routeAuthStrategyAuthenticator("missing"); authenticator != nil {
		t.Fatalf("expected no direct authenticator for missing strategy")
	}
	if source, ok := routeAuthStrategyPrincipalSource(config.AuthStrategyConfig{Type: "missing"}); ok || source != "" {
		t.Fatalf("expected missing strategy to have no principal source, got ok=%v source=%q", ok, source)
	}
	if source, ok := routeAuthStrategyOpaqueBearerSampleSource(config.AuthStrategyConfig{Type: "missing"}); ok || source != "" {
		t.Fatalf("expected missing strategy to have no opaque sample source, got ok=%v source=%q", ok, source)
	}
}

func TestRouteAuthStrategyPrincipalSourceUsesRuntime(t *testing.T) {
	tests := []struct {
		name       string
		strategy   config.AuthStrategyConfig
		wantSource string
		wantOK     bool
	}{
		{name: "api_key", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeAPIKey}, wantSource: principalSourceAPIKey, wantOK: true},
		{name: "mtls", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeMTLS}, wantSource: principalSourceMTLS, wantOK: true},
		{name: "ldap_bind", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeLDAPBind}, wantSource: principalSourceLDAP, wantOK: true},
		{name: "anonymous", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeAnonymous}},
	}

	for _, tt := range tests {
		source, ok := routeAuthStrategyPrincipalSource(tt.strategy)
		if source != tt.wantSource || ok != tt.wantOK {
			t.Fatalf("%s: expected source=%q ok=%v, got source=%q ok=%v", tt.name, tt.wantSource, tt.wantOK, source, ok)
		}
	}
}

func TestRouteAuthStrategyOpaqueBearerSampleSourceUsesRuntimeEligibility(t *testing.T) {
	tests := []struct {
		name       string
		strategy   config.AuthStrategyConfig
		wantSource string
		wantOK     bool
	}{
		{name: "oidc_jwt", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT}, wantSource: principalSourceJWT, wantOK: true},
		{name: "oauth2_introspection", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeOAuth2Introspection}, wantSource: principalSourceOAuth2, wantOK: true},
		{name: "api_key", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeAPIKey}},
		{name: "mtls", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeMTLS}},
		{name: "ldap_bind", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeLDAPBind}},
		{name: "anonymous", strategy: config.AuthStrategyConfig{Type: config.AuthStrategyTypeAnonymous}},
	}

	for _, tt := range tests {
		source, ok := routeAuthStrategyOpaqueBearerSampleSource(tt.strategy)
		if source != tt.wantSource || ok != tt.wantOK {
			t.Fatalf("%s: expected source=%q ok=%v, got source=%q ok=%v", tt.name, tt.wantSource, tt.wantOK, source, ok)
		}
	}
}

func TestAuthenticateRouteStrategyIfSupportedInjectsAuthenticatedPrincipal(t *testing.T) {
	runtime := routeAuthStrategyRuntime{
		PrincipalSource: principalSourceJWT,
		AuthenticatorFactory: func(*Gateway) routeAuthStrategyAuthenticator {
			return func(*http.Request, config.AuthStrategyConfig) (authcontext.Principal, bool) {
				return authcontext.Principal{Source: principalSourceJWT, Subject: "user-123"}, true
			}
		},
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.local/orders", nil)
	gw := &Gateway{}
	nextReq, principal, ok := gw.authenticateRouteStrategyWithRuntime(
		req,
		config.AuthStrategyConfig{Type: "test_direct_auth"},
		authcontext.Principal{Source: principalSourceAPIKey, Subject: "client-a"},
		true,
		runtime,
	)

	if !ok || principal.Source != principalSourceJWT || principal.Subject != "user-123" {
		t.Fatalf("expected direct authenticator principal, got ok=%v principal=%+v", ok, principal)
	}
	contextPrincipal, ok := authcontext.PrincipalFromContext(nextReq.Context())
	if !ok || contextPrincipal.Subject != "user-123" {
		t.Fatalf("expected authenticated principal in request context, got ok=%v principal=%+v", ok, contextPrincipal)
	}
}

func TestRouteAuthStrategyMatchesUsesRuntimePrincipalSource(t *testing.T) {
	strategy := config.AuthStrategyConfig{Type: config.AuthStrategyTypeOAuth2Introspection}
	if !routeAuthStrategyMatches(&config.Config{}, strategy, authcontext.Principal{Source: principalSourceOAuth2}) {
		t.Fatalf("expected oauth2 principal to match oauth2_introspection runtime")
	}
	if routeAuthStrategyMatches(&config.Config{}, strategy, authcontext.Principal{Source: principalSourceJWT}) {
		t.Fatalf("expected jwt principal to be rejected for oauth2_introspection runtime")
	}
}
