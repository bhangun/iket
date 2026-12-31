package main

import (
	"fmt"
	"net/http"
	"strings"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
)

type identityProviderRoutePreview struct {
	Route             *iketconfig.RouterConfig
	Matched           bool
	MatchReason       string
	AccessOutcome     string
	AccessReason      string
	AccessAudit       *gateway.RouteAccessDecisionAudit
	ProjectedHeaders  map[string][]string
	PolicyInspection  *gateway.RoutePolicyInspection
	SelectedBackend   *simulateBackendCandidate
	BackendCandidates []simulateBackendCandidate
}

func deriveIdentityProviderPrincipalFromToken(cfg *iketconfig.Config, preview identityProviderRoutePreview, bearerToken string, allowLiveIntrospection bool) (*simulatePrincipalSummary, []string) {
	token := strings.TrimSpace(bearerToken)
	if token == "" {
		return nil, nil
	}
	if !preview.Matched {
		return nil, []string{"sample bearer token could not be evaluated because the selected route did not match"}
	}
	if preview.PolicyInspection == nil {
		return nil, []string{"sample bearer token could not be evaluated because the selected route policy could not be inspected"}
	}
	if cfg == nil || preview.Route == nil {
		return nil, []string{"sample bearer token could not be evaluated because the selected route context was unavailable"}
	}
	resolution := gateway.DeriveSamplePrincipalForRoute(cfg, *preview.Route, token, allowLiveIntrospection)
	if resolution.Principal == nil {
		if len(resolution.Notes) == 0 {
			return nil, []string{"sample bearer token could not be normalized for the selected route"}
		}
		return nil, resolution.Notes
	}
	return summarizePrincipal(resolution.Principal), resolution.Notes
}

func evaluateIdentityProviderRoutePreview(cfg *iketconfig.Config, providerName, routePath, routeMethod string, routeHeaders http.Header, routeBucketKey string, summary *simulatePrincipalSummary) identityProviderRoutePreview {
	preview := identityProviderRoutePreview{MatchReason: "no_routes"}
	if cfg == nil {
		return preview
	}
	simulation, err := gateway.ExplainRouteSimulation(cfg, gateway.RouteSimulationOptions{
		Method:                routeMethod,
		Path:                  routePath,
		Headers:               routeHeaders,
		BucketKey:             routeBucketKey,
		PolicyBucketKey:       routeBucketKey,
		Principal:             principalFromSummaryPtr(summary),
		ConfigRuntimeBackends: true,
		PrincipalForRoute: func(route iketconfig.RouterConfig, principal *authcontext.Principal) *authcontext.Principal {
			return principalForRouteAccessPreview(cfg, providerName, route, summary)
		},
	})
	if err != nil {
		preview.MatchReason = "simulation_error"
		return preview
	}
	for _, decision := range simulation.Routes {
		if preview.MatchReason == "no_routes" {
			preview.MatchReason = decision.MatchReason
		}
		if !decision.Selected {
			continue
		}
		route := decision.Route
		preview.Route = &route
		preview.Matched = decision.Matched
		preview.MatchReason = decision.MatchReason
		inspection := decision.PolicyInspection
		preview.PolicyInspection = &inspection
		preview.SelectedBackend = decision.SelectedBackendCandidate()
		preview.BackendCandidates = decision.BackendCandidates
		preview.AccessOutcome = decision.AccessOutcome
		preview.AccessReason = decision.AccessReason
		preview.AccessAudit = decision.AccessAudit
		if summary != nil {
			preview.ProjectedHeaders = cloneHeaderMap(gateway.BuildIdentityProjectionHeaders(route, authcontext.IdentityContextFromPrincipal(principalFromSummary(*summary))))
		}
		break
	}
	return preview
}

func principalFromSummary(summary simulatePrincipalSummary) authcontext.Principal {
	custom := cloneStringMap(summary.Custom)
	if custom == nil {
		custom = map[string]string{}
	}
	if summary.Tenant != "" {
		custom["tenant"] = summary.Tenant
	}
	return authcontext.Principal{
		Source:   summary.Source,
		Subject:  summary.Subject,
		UserID:   summary.Subject,
		ClientID: summary.ClientID,
		Issuer:   summary.Issuer,
		Audience: append([]string(nil), summary.Audience...),
		Roles:    append([]string(nil), summary.Roles...),
		Groups:   append([]string(nil), summary.Groups...),
		Scopes:   append([]string(nil), summary.Scopes...),
		Custom:   custom,
	}
}

func principalFromSummaryPtr(summary *simulatePrincipalSummary) *authcontext.Principal {
	if summary == nil {
		return nil
	}
	principal := principalFromSummary(*summary)
	return &principal
}

func principalForRouteAccessPreview(cfg *iketconfig.Config, providerName string, route iketconfig.RouterConfig, summary *simulatePrincipalSummary) *authcontext.Principal {
	if summary == nil {
		return nil
	}
	principal := principalFromSummary(*summary)
	strategyName := strings.TrimSpace(route.AuthStrategy)
	if cfg == nil || strategyName == "" {
		return &principal
	}
	strategy, ok := cfg.Auth.Strategies[strategyName]
	if !ok {
		return &principal
	}
	if strategyProvider := strings.TrimSpace(strategy.Provider); strategyProvider != "" && !strings.EqualFold(strategyProvider, strings.TrimSpace(providerName)) {
		return &principal
	}
	if source := identityProviderPreviewSourceForAuthStrategyType(strategy.Type); source != "" {
		principal.Source = source
	}
	return &principal
}

func identityProviderPreviewSourceForAuthStrategyType(strategyType string) string {
	switch strings.ToLower(strings.TrimSpace(strategyType)) {
	case "oidc_jwt":
		return "jwt"
	case "oauth2_introspection":
		return "oauth2"
	case "api_key":
		return "apikey"
	case "mtls":
		return "mtls"
	case "ldap_bind":
		return "ldap"
	default:
		return ""
	}
}

func diffIdentityProviderRouteContract(primaryOutcome, primaryReason, comparedOutcome, comparedReason string, primaryHeaders, comparedHeaders map[string][]string, selectedBackend, comparedSelectedBackend *simulateBackendCandidate, inspection, comparedInspection *gateway.RoutePolicyInspection, routePath, comparedRoutePath, routeMethod, comparedRouteMethod, bucketKey, comparedBucketKey string) []string {
	diffs := make([]string, 0)
	appendIfChanged := func(field, left, right string) {
		if strings.TrimSpace(left) != strings.TrimSpace(right) {
			diffs = append(diffs, fmt.Sprintf("%s: %q -> %q", field, left, right))
		}
	}
	appendIfChanged("route_path", routePath, comparedRoutePath)
	appendIfChanged("route_method", routeMethod, comparedRouteMethod)
	appendIfChanged("route_bucket_key", bucketKey, comparedBucketKey)
	appendIfChanged("route_access_outcome", primaryOutcome, comparedOutcome)
	appendIfChanged("route_access_reason", primaryReason, comparedReason)
	appendIfChanged("projected_headers", formatSimulationHeaders(primaryHeaders), formatSimulationHeaders(comparedHeaders))
	if selectedBackend != nil {
		diffs = append(diffs, fmt.Sprintf("selected_backend: stable index=%d host=%s weight=%d", selectedBackend.Index, selectedBackend.EffectiveHost, selectedBackend.Weight))
	}
	if selectedBackend != nil || comparedSelectedBackend != nil {
		left := ""
		right := ""
		if selectedBackend != nil {
			left = fmt.Sprintf("index=%d host=%s weight=%d", selectedBackend.Index, selectedBackend.EffectiveHost, selectedBackend.Weight)
		}
		if comparedSelectedBackend != nil {
			right = fmt.Sprintf("index=%d host=%s weight=%d", comparedSelectedBackend.Index, comparedSelectedBackend.EffectiveHost, comparedSelectedBackend.Weight)
		}
		appendIfChanged("selected_backend_context", left, right)
	}
	if inspection != nil && len(inspection.IdentityProjectionFieldSources) > 0 {
		diffs = append(diffs, "identity_projection_field_sources: "+formatStringMap(inspection.IdentityProjectionFieldSources))
	}
	if inspection != nil || comparedInspection != nil {
		left := ""
		right := ""
		if inspection != nil {
			left = formatStringMap(inspection.IdentityProjectionFieldSources)
		}
		if comparedInspection != nil {
			right = formatStringMap(comparedInspection.IdentityProjectionFieldSources)
		}
		appendIfChanged("identity_projection_field_sources_compare", left, right)
	}
	return diffs
}
