package gateway

import (
	"context"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

type routeAccessExplainState struct {
	result        RouteAccessExplanation
	requirements  []string
	notes         []string
	ctx           context.Context
	route         config.RouterConfig
	service       *config.Service
	principal     *authcontext.Principal
	authenticated bool
}

func newRouteAccessExplainState(route config.RouterConfig, service *config.Service, principal *authcontext.Principal) *routeAccessExplainState {
	state := &routeAccessExplainState{
		result: RouteAccessExplanation{
			Outcome: RouteAccessOutcomeAllowed,
			Reason:  RouteAccessReasonPublicRoute,
		},
		ctx:           context.Background(),
		route:         route,
		service:       service,
		principal:     principal,
		authenticated: principal != nil,
	}
	if principal != nil {
		state.ctx = authcontext.WithPrincipal(state.ctx, *principal)
	}
	return state
}

func (state *routeAccessExplainState) checkAuthPlugin(authPlugin string) (RouteAccessExplanation, bool) {
	if authPlugin == "" {
		return RouteAccessExplanation{}, false
	}
	state.require("authenticated principal satisfying auth_plugin " + authPlugin)
	if !state.authenticated {
		return state.deny(RouteAccessReasonAuthenticationRequiredByPlugin), true
	}
	if matched, known := routeAuthPluginPrincipalMatches(authPlugin, *state.principal); known {
		if !matched {
			return state.deny(RouteAccessReasonAuthPluginMismatch), true
		}
		return RouteAccessExplanation{}, false
	}
	state.note("auth_plugin " + authPlugin + " is not fully simulated; provided principal is treated as authenticated only")
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) checkRequiredAuthentication(route config.RouterConfig) (RouteAccessExplanation, bool) {
	if !route.RequireAuth || state.authenticated {
		return RouteAccessExplanation{}, false
	}
	state.require("authenticated request")
	return state.deny(RouteAccessReasonAuthenticationRequired), true
}

func (state *routeAccessExplainState) checkAuthStrategy(cfg *config.Config, strategyName string) (RouteAccessExplanation, bool) {
	if strategyName == "" {
		return RouteAccessExplanation{}, false
	}
	state.result.StrategyName = strategyName
	if cfg == nil {
		return state.contractError(RouteAccessReasonUnknownAuthStrategy), true
	}
	strategy, ok := cfg.Auth.Strategies[strategyName]
	if !ok {
		return state.contractError(RouteAccessReasonUnknownAuthStrategy), true
	}
	state.result.StrategyType = strings.TrimSpace(strategy.Type)
	if routeAuthStrategyIsAnonymous(strategy) {
		return RouteAccessExplanation{}, false
	}
	state.require("authenticated principal satisfying auth_strategy " + strategyName)
	if !state.authenticated {
		return state.deny(RouteAccessReasonAuthenticationRequiredByStrategy), true
	}
	if evaluation := evaluateRouteAuthStrategyMatch(cfg, strategy, *state.principal); !evaluation.Matched {
		return state.denyAuthStrategyMismatch(evaluation), true
	}
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) checkRouteRoles(route config.RouterConfig) (RouteAccessExplanation, bool) {
	if !route.RequireAuth || len(route.Roles) == 0 {
		return RouteAccessExplanation{}, false
	}
	state.require("roles: " + strings.Join(route.Roles, ", "))
	if matched, present := authcontext.HasAnyRole(state.ctx, route.Roles); !present || !matched {
		return state.deny(RouteAccessReasonRolesRequired), true
	}
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) checkServiceGroup(route config.RouterConfig, service *config.Service) (RouteAccessExplanation, bool) {
	if !route.RequireAuth || service == nil || strings.TrimSpace(service.Group) == "" {
		return RouteAccessExplanation{}, false
	}
	state.require("service group: " + service.Group)
	if matched, present := authcontext.HasGroup(state.ctx, service.Group); !present || !matched {
		return state.deny(RouteAccessReasonServiceGroupRequired), true
	}
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) checkRouteScopes(route config.RouterConfig, service *config.Service) (RouteAccessExplanation, bool) {
	if !route.RequireAuth {
		return RouteAccessExplanation{}, false
	}
	allRequiredScopes := append([]string{}, route.Scopes...)
	if service != nil && len(service.Scopes) > 0 {
		allRequiredScopes = append(append([]string{}, service.Scopes...), route.Scopes...)
	}
	if len(allRequiredScopes) == 0 {
		return RouteAccessExplanation{}, false
	}
	state.require("scopes: " + strings.Join(allRequiredScopes, ", "))
	if matched, present := authcontext.HasAnyScope(state.ctx, allRequiredScopes); !present || !matched {
		return state.deny(RouteAccessReasonScopesRequired), true
	}
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) checkAuthorizationPolicy(cfg *config.Config, policyName string) (RouteAccessExplanation, bool) {
	if policyName == "" {
		return RouteAccessExplanation{}, false
	}
	state.result.AuthorizationPolicy = policyName
	if cfg == nil {
		return state.contractError(RouteAccessReasonUnknownAuthorizationPolicy), true
	}
	policy, ok := cfg.Authorization.Policies[policyName]
	if !ok {
		return state.contractError(RouteAccessReasonUnknownAuthorizationPolicy), true
	}
	state.require("authorization policy " + policyName)
	if !state.authenticated {
		return state.denyWithNotes(RouteAccessReasonAuthorizationPolicyRequiresIdentity), true
	}
	identity := authcontext.IdentityContextFromPrincipal(*state.principal)
	if evaluation := evaluateAuthorizationPolicyMatch(identity, policy); !evaluation.Matched {
		return state.denyAuthorizationPolicyDenied(evaluation), true
	}
	return RouteAccessExplanation{}, false
}

func (state *routeAccessExplainState) require(requirement string) {
	state.requirements = append(state.requirements, requirement)
}

func (state *routeAccessExplainState) note(note string) {
	state.notes = append(state.notes, note)
}

func (state *routeAccessExplainState) contractError(reason string) RouteAccessExplanation {
	state.result.Outcome = RouteAccessOutcomeError
	state.result.Reason = reason
	if len(state.requirements) > 0 {
		state.result.Requirements = state.requirements
	}
	if len(state.notes) > 0 {
		state.result.Notes = state.notes
	}
	return state.withAudit(state.result)
}

func (state *routeAccessExplainState) denyAuthStrategyMismatch(evaluation routeAuthStrategyMatchEvaluation) RouteAccessExplanation {
	if reason := strings.TrimSpace(evaluation.Reason); reason != "" {
		state.note("auth_strategy mismatch reason: " + reason)
	}
	return state.denyWithNotes(RouteAccessReasonAuthStrategyMismatch)
}

func (state *routeAccessExplainState) denyAuthorizationPolicyDenied(evaluation routeAuthorizationPolicyMatchEvaluation) RouteAccessExplanation {
	if reason := strings.TrimSpace(evaluation.Reason); reason != "" {
		state.note("authorization_policy denial reason: " + reason)
	}
	return state.denyWithNotes(RouteAccessReasonAuthorizationPolicyDenied)
}

func (state *routeAccessExplainState) deny(reason string) RouteAccessExplanation {
	state.result.Outcome = RouteAccessOutcomeDenied
	state.result.Reason = reason
	state.result.Requirements = state.requirements
	return state.withAudit(state.result)
}

func (state *routeAccessExplainState) denyWithNotes(reason string) RouteAccessExplanation {
	result := state.deny(reason)
	result.Notes = state.notes
	return result
}

func (state *routeAccessExplainState) finalize() RouteAccessExplanation {
	if len(state.requirements) > 0 {
		state.result.Requirements = state.requirements
	}
	if len(state.notes) > 0 {
		state.result.Notes = state.notes
	}
	if state.authenticated && len(state.requirements) > 0 {
		if len(state.notes) > 0 {
			state.result.Reason = RouteAccessReasonSamplePrincipalSatisfiesSimulated
		} else {
			state.result.Reason = RouteAccessReasonSamplePrincipalSatisfiesRoute
		}
	}
	return state.withAudit(state.result)
}

func (state *routeAccessExplainState) withAudit(result RouteAccessExplanation) RouteAccessExplanation {
	result.Audit = buildRouteAccessDecisionAudit(state.route, state.service, state.principal, state.authenticated, result, state.requirements, state.notes)
	return result
}
