package gateway

import (
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

const (
	routeAuthStrategyMatchReasonMatched                 = "matched"
	routeAuthStrategyMatchReasonAnonymous               = "anonymous"
	routeAuthStrategyMatchReasonUnknownStrategy         = "unknown_strategy"
	routeAuthStrategyMatchReasonMissingPrincipalSource  = "missing_principal_source"
	routeAuthStrategyMatchReasonPrincipalSourceMismatch = "principal_source_mismatch"
	routeAuthStrategyMatchReasonProviderConfigRequired  = "provider_config_required"
	routeAuthStrategyMatchReasonProviderNotFound        = "provider_not_found"
	routeAuthStrategyMatchReasonIssuerMismatch          = "issuer_mismatch"
	routeAuthStrategyMatchReasonAudienceMismatch        = "audience_mismatch"
)

type routeAuthStrategyMatchEvaluation struct {
	Matched bool
	Reason  string
}

func routeAuthStrategyMatches(cfg *config.Config, strategy config.AuthStrategyConfig, principal authcontext.Principal) bool {
	return evaluateRouteAuthStrategyMatch(cfg, strategy, principal).Matched
}

func evaluateRouteAuthStrategyMatch(cfg *config.Config, strategy config.AuthStrategyConfig, principal authcontext.Principal) routeAuthStrategyMatchEvaluation {
	runtime, ok := routeAuthStrategyRuntimeFor(strategy.Type)
	if !ok {
		return routeAuthStrategyMatchFailed(routeAuthStrategyMatchReasonUnknownStrategy)
	}
	if runtime.Anonymous {
		return routeAuthStrategyMatchPassed(routeAuthStrategyMatchReasonAnonymous)
	}
	if !routeAuthStrategyPrincipalSourceMatches(runtime, principal) {
		if strings.TrimSpace(runtime.PrincipalSource) == "" {
			return routeAuthStrategyMatchFailed(routeAuthStrategyMatchReasonMissingPrincipalSource)
		}
		return routeAuthStrategyMatchFailed(routeAuthStrategyMatchReasonPrincipalSourceMismatch)
	}
	if ok, reason := routeAuthStrategyProviderMatches(cfg, strategy, principal); !ok {
		return routeAuthStrategyMatchFailed(reason)
	}
	if len(strategy.AllowedAudiences) > 0 && !intersectsFolded(principal.Audience, strategy.AllowedAudiences) {
		return routeAuthStrategyMatchFailed(routeAuthStrategyMatchReasonAudienceMismatch)
	}
	return routeAuthStrategyMatchPassed(routeAuthStrategyMatchReasonMatched)
}

func routeAuthStrategyPrincipalSourceMatches(runtime routeAuthStrategyRuntime, principal authcontext.Principal) bool {
	return strings.TrimSpace(runtime.PrincipalSource) != "" && principal.Source == runtime.PrincipalSource
}

func routeAuthStrategyProviderMatches(cfg *config.Config, strategy config.AuthStrategyConfig, principal authcontext.Principal) (bool, string) {
	providerName := strings.TrimSpace(strategy.Provider)
	if providerName == "" {
		return true, ""
	}
	if cfg == nil {
		return false, routeAuthStrategyMatchReasonProviderConfigRequired
	}
	provider, ok := cfg.Identity.Providers[providerName]
	if !ok {
		return false, routeAuthStrategyMatchReasonProviderNotFound
	}
	if issuer := strings.TrimSpace(provider.Issuer); issuer != "" && !strings.EqualFold(strings.TrimSpace(principal.Issuer), issuer) {
		return false, routeAuthStrategyMatchReasonIssuerMismatch
	}
	return true, ""
}

func routeAuthStrategyMatchPassed(reason string) routeAuthStrategyMatchEvaluation {
	return routeAuthStrategyMatchEvaluation{Matched: true, Reason: reason}
}

func routeAuthStrategyMatchFailed(reason string) routeAuthStrategyMatchEvaluation {
	return routeAuthStrategyMatchEvaluation{Reason: reason}
}
