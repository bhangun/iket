package gateway

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func (g *Gateway) routeAuthStrategyMiddleware(route config.RouterConfig) func(http.Handler) http.Handler {
	strategyName := strings.TrimSpace(route.AuthStrategy)
	strategy, ok := g.config.Auth.Strategies[strategyName]
	if !ok {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeRouteAuthzError(w, http.StatusInternalServerError, "Unknown auth strategy")
			})
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if routeAuthStrategyIsAnonymous(strategy) {
				next.ServeHTTP(w, r)
				return
			}

			principal, ok := authcontext.PrincipalFromContext(r.Context())
			if !ok || !routeAuthStrategyMatches(g.config, strategy, principal) {
				r, principal, ok = g.authenticateRouteStrategyIfSupported(r, strategy, principal, ok)
			}

			if !ok {
				writeRouteAuthzError(w, http.StatusUnauthorized, "Authentication required")
				return
			}

			if !routeAuthStrategyMatches(g.config, strategy, principal) {
				writeRouteAuthzError(w, http.StatusUnauthorized, "Authenticated principal does not satisfy route auth strategy")
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func (g *Gateway) routeAuthorizationPolicyMiddleware(route config.RouterConfig) func(http.Handler) http.Handler {
	policyName := strings.TrimSpace(route.AuthorizationPolicy)
	policy, ok := g.config.Authorization.Policies[policyName]
	if !ok {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeRouteAuthzError(w, http.StatusInternalServerError, "Unknown authorization policy")
			})
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, ok := authcontext.IdentityContextFromContext(r.Context())
			if !ok {
				writeRouteAuthzError(w, http.StatusForbidden, "No authenticated identity found for authorization policy")
				return
			}
			if !authorizationPolicyMatches(identity, policy) {
				writeRouteAuthzError(w, http.StatusForbidden, "Authorization policy denied request")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func AuthorizationPolicyMatchesIdentity(identity authcontext.IdentityContext, policy config.AuthorizationPolicyConfig) bool {
	return authorizationPolicyMatches(identity, policy)
}

func intersectsFolded(left []string, right []string) bool {
	for _, candidate := range left {
		if containsFolded(right, candidate) {
			return true
		}
	}
	return false
}

func containsAllFolded(have []string, required []string) bool {
	for _, candidate := range required {
		if !containsFolded(have, candidate) {
			return false
		}
	}
	return true
}

func containsFolded(values []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" {
		return false
	}
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), target) {
			return true
		}
	}
	return false
}

func writeRouteAuthzError(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":   http.StatusText(statusCode),
		"message": message,
	})
}
