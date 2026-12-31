package gateway

import (
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestEvaluateRouteAuthStrategyMatchReportsReasons(t *testing.T) {
	cfg := &config.Config{
		Identity: config.IdentityConfig{
			Providers: map[string]config.IdentityProviderConfig{
				"main": {Issuer: "https://issuer.example.com"},
			},
		},
	}

	tests := []struct {
		name       string
		cfg        *config.Config
		strategy   config.AuthStrategyConfig
		principal  authcontext.Principal
		wantMatch  bool
		wantReason string
	}{
		{
			name:       "anonymous",
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeAnonymous},
			wantMatch:  true,
			wantReason: routeAuthStrategyMatchReasonAnonymous,
		},
		{
			name:       "unknown strategy",
			strategy:   config.AuthStrategyConfig{Type: "custom"},
			wantReason: routeAuthStrategyMatchReasonUnknownStrategy,
		},
		{
			name:       "principal source mismatch",
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOAuth2Introspection},
			principal:  authcontext.Principal{Source: principalSourceJWT},
			wantReason: routeAuthStrategyMatchReasonPrincipalSourceMismatch,
		},
		{
			name:       "provider config required",
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT, Provider: "main"},
			principal:  authcontext.Principal{Source: principalSourceJWT, Issuer: "https://issuer.example.com"},
			wantReason: routeAuthStrategyMatchReasonProviderConfigRequired,
		},
		{
			name:       "provider not found",
			cfg:        cfg,
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT, Provider: "missing"},
			principal:  authcontext.Principal{Source: principalSourceJWT, Issuer: "https://issuer.example.com"},
			wantReason: routeAuthStrategyMatchReasonProviderNotFound,
		},
		{
			name:       "issuer mismatch",
			cfg:        cfg,
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT, Provider: "main"},
			principal:  authcontext.Principal{Source: principalSourceJWT, Issuer: "https://other.example.com"},
			wantReason: routeAuthStrategyMatchReasonIssuerMismatch,
		},
		{
			name:       "audience mismatch",
			cfg:        cfg,
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT, Provider: "main", AllowedAudiences: []string{"gateway"}},
			principal:  authcontext.Principal{Source: principalSourceJWT, Issuer: "https://issuer.example.com", Audience: []string{"other"}},
			wantReason: routeAuthStrategyMatchReasonAudienceMismatch,
		},
		{
			name:       "matched",
			cfg:        cfg,
			strategy:   config.AuthStrategyConfig{Type: config.AuthStrategyTypeOIDCJWT, Provider: "main", AllowedAudiences: []string{"gateway"}},
			principal:  authcontext.Principal{Source: principalSourceJWT, Issuer: "https://issuer.example.com", Audience: []string{"gateway"}},
			wantMatch:  true,
			wantReason: routeAuthStrategyMatchReasonMatched,
		},
	}

	for _, tt := range tests {
		evaluation := evaluateRouteAuthStrategyMatch(tt.cfg, tt.strategy, tt.principal)
		if evaluation.Matched != tt.wantMatch || evaluation.Reason != tt.wantReason {
			t.Fatalf("%s: expected matched=%v reason=%q, got %+v", tt.name, tt.wantMatch, tt.wantReason, evaluation)
		}
	}
}
