package gateway

import (
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

type routeAuthStrategyAuthenticator func(*http.Request, config.AuthStrategyConfig) (authcontext.Principal, bool)

type routeAuthStrategyAuthenticatorFactory func(*Gateway) routeAuthStrategyAuthenticator

type routeAuthStrategyRuntime struct {
	PrincipalSource           string
	Anonymous                 bool
	AcceptsOpaqueBearerSample bool
	AuthenticatorFactory      routeAuthStrategyAuthenticatorFactory
}

type routeAuthStrategyRuntimeDefinition struct {
	Type    string
	Runtime routeAuthStrategyRuntime
}

func routeAuthStrategyRuntimeDefinitions() []routeAuthStrategyRuntimeDefinition {
	return []routeAuthStrategyRuntimeDefinition{
		{
			Type: config.AuthStrategyTypeAnonymous,
			Runtime: routeAuthStrategyRuntime{
				Anonymous: true,
			},
		},
		{
			Type: config.AuthStrategyTypeAPIKey,
			Runtime: routeAuthStrategyRuntime{
				PrincipalSource: principalSourceAPIKey,
			},
		},
		{
			Type: config.AuthStrategyTypeMTLS,
			Runtime: routeAuthStrategyRuntime{
				PrincipalSource: principalSourceMTLS,
			},
		},
		{
			Type: config.AuthStrategyTypeOIDCJWT,
			Runtime: routeAuthStrategyRuntime{
				PrincipalSource:           principalSourceJWT,
				AcceptsOpaqueBearerSample: true,
				AuthenticatorFactory: func(g *Gateway) routeAuthStrategyAuthenticator {
					return g.authenticateRouteOIDCJWT
				},
			},
		},
		{
			Type: config.AuthStrategyTypeOAuth2Introspection,
			Runtime: routeAuthStrategyRuntime{
				PrincipalSource:           principalSourceOAuth2,
				AcceptsOpaqueBearerSample: true,
				AuthenticatorFactory: func(g *Gateway) routeAuthStrategyAuthenticator {
					return g.authenticateRouteOAuth2Introspection
				},
			},
		},
		{
			Type: config.AuthStrategyTypeLDAPBind,
			Runtime: routeAuthStrategyRuntime{
				PrincipalSource: principalSourceLDAP,
				AuthenticatorFactory: func(g *Gateway) routeAuthStrategyAuthenticator {
					return g.authenticateRouteLDAPBind
				},
			},
		},
	}
}

func (g *Gateway) authenticateRouteStrategyIfSupported(
	r *http.Request,
	strategy config.AuthStrategyConfig,
	principal authcontext.Principal,
	hasPrincipal bool,
) (*http.Request, authcontext.Principal, bool) {
	runtime, ok := routeAuthStrategyRuntimeFor(strategy.Type)
	if !ok {
		return r, principal, hasPrincipal
	}
	return g.authenticateRouteStrategyWithRuntime(r, strategy, principal, hasPrincipal, runtime)
}

func (g *Gateway) authenticateRouteStrategyWithRuntime(
	r *http.Request,
	strategy config.AuthStrategyConfig,
	principal authcontext.Principal,
	hasPrincipal bool,
	runtime routeAuthStrategyRuntime,
) (*http.Request, authcontext.Principal, bool) {
	authenticator := g.routeAuthStrategyAuthenticatorFromRuntime(runtime)
	if authenticator == nil {
		return r, principal, hasPrincipal
	}
	authenticated, matched := authenticator(r, strategy)
	if !matched {
		return r, principal, hasPrincipal
	}
	return r.WithContext(authcontext.WithPrincipal(r.Context(), authenticated)), authenticated, true
}

func (g *Gateway) routeAuthStrategyAuthenticator(strategyType string) routeAuthStrategyAuthenticator {
	runtime, ok := routeAuthStrategyRuntimeFor(strategyType)
	if !ok {
		return nil
	}
	return g.routeAuthStrategyAuthenticatorFromRuntime(runtime)
}

func (g *Gateway) routeAuthStrategyAuthenticatorFromRuntime(runtime routeAuthStrategyRuntime) routeAuthStrategyAuthenticator {
	if runtime.AuthenticatorFactory == nil {
		return nil
	}
	return runtime.AuthenticatorFactory(g)
}

func routeAuthStrategyRuntimeFor(strategyType string) (routeAuthStrategyRuntime, bool) {
	strategyType = strings.TrimSpace(strategyType)
	for _, definition := range routeAuthStrategyRuntimeDefinitions() {
		if definition.Type == strategyType {
			return definition.Runtime, true
		}
	}
	return routeAuthStrategyRuntime{}, false
}

func routeAuthStrategyIsAnonymous(strategy config.AuthStrategyConfig) bool {
	runtime, ok := routeAuthStrategyRuntimeFor(strategy.Type)
	return ok && runtime.Anonymous
}

func routeAuthStrategyPrincipalSource(strategy config.AuthStrategyConfig) (string, bool) {
	runtime, ok := routeAuthStrategyRuntimeFor(strategy.Type)
	if !ok || strings.TrimSpace(runtime.PrincipalSource) == "" {
		return "", false
	}
	return runtime.PrincipalSource, true
}

func routeAuthStrategyOpaqueBearerSampleSource(strategy config.AuthStrategyConfig) (string, bool) {
	runtime, ok := routeAuthStrategyRuntimeFor(strategy.Type)
	if !ok || !runtime.AcceptsOpaqueBearerSample || strings.TrimSpace(runtime.PrincipalSource) == "" {
		return "", false
	}
	return runtime.PrincipalSource, true
}
