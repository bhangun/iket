package gateway

import (
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

type RouteAccessExplanation struct {
	Outcome             string                    `json:"outcome"`
	Reason              string                    `json:"reason"`
	StrategyName        string                    `json:"strategy_name,omitempty"`
	StrategyType        string                    `json:"strategy_type,omitempty"`
	AuthorizationPolicy string                    `json:"authorization_policy,omitempty"`
	Requirements        []string                  `json:"requirements,omitempty"`
	Notes               []string                  `json:"notes,omitempty"`
	Audit               *RouteAccessDecisionAudit `json:"audit,omitempty"`
}

func ExplainRouteAccess(cfg *config.Config, route config.RouterConfig) RouteAccessExplanation {
	return NormalizeRouteAccessExplanation(explainRouteAccess(cfg, route, nil))
}

func ExplainRouteAccessWithPrincipal(cfg *config.Config, route config.RouterConfig, principal *authcontext.Principal) RouteAccessExplanation {
	return NormalizeRouteAccessExplanation(explainRouteAccess(cfg, route, principal))
}

func explainRouteAccess(cfg *config.Config, route config.RouterConfig, principal *authcontext.Principal) RouteAccessExplanation {
	service := routeAccessService(cfg, route)
	state := newRouteAccessExplainState(route, service, principal)
	strategyName := strings.TrimSpace(route.AuthStrategy)
	policyName := strings.TrimSpace(route.AuthorizationPolicy)
	authPlugin := strings.TrimSpace(route.AuthPlugin)
	if result, done := state.checkAuthPlugin(authPlugin); done {
		return result
	}
	if result, done := state.checkRequiredAuthentication(route); done {
		return result
	}
	if result, done := state.checkAuthStrategy(cfg, strategyName); done {
		return result
	}
	if result, done := state.checkRouteRoles(route); done {
		return result
	}
	if result, done := state.checkServiceGroup(route, service); done {
		return result
	}
	if result, done := state.checkRouteScopes(route, service); done {
		return result
	}
	if result, done := state.checkAuthorizationPolicy(cfg, policyName); done {
		return result
	}

	return state.finalize()
}

func routeAccessService(cfg *config.Config, route config.RouterConfig) *config.Service {
	if cfg == nil {
		return nil
	}
	return cfg.FindServiceForRoute(route.Path, "", route.MatchHeaders)
}
