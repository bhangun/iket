package gateway

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

type RouteSimulationOptions struct {
	Method                string
	Path                  string
	Headers               http.Header
	BucketKey             string
	PolicyBucketKey       string
	Principal             *authcontext.Principal
	PrincipalForRoute     func(route config.RouterConfig, principal *authcontext.Principal) *authcontext.Principal
	ConfigRuntimeBackends bool
}

type RouteSimulationResult struct {
	SampleMethod    string                    `json:"sample_method"`
	SamplePath      string                    `json:"sample_path"`
	SampleHeaders   map[string][]string       `json:"sample_headers,omitempty"`
	BucketKey       string                    `json:"bucket_key,omitempty"`
	SamplePrincipal *RouteSimulationPrincipal `json:"sample_principal,omitempty"`
	Routes          []RouteSimulationDecision `json:"routes"`
}

type RouteSimulationDecision struct {
	RouteName                           string                             `json:"route_name"`
	ServiceName                         string                             `json:"service_name"`
	RoutePath                           string                             `json:"route_path"`
	RequestPath                         string                             `json:"request_path"`
	Matched                             bool                               `json:"matched"`
	Selected                            bool                               `json:"selected,omitempty"`
	SpecificityScore                    int                                `json:"specificity_score,omitempty"`
	MatchReason                         string                             `json:"match_reason,omitempty"`
	RouteVars                           map[string]string                  `json:"route_vars,omitempty"`
	ProxiedPath                         string                             `json:"proxied_path,omitempty"`
	Destination                         string                             `json:"destination,omitempty"`
	SelectedBackendIndex                int                                `json:"selected_backend_index,omitempty"`
	SelectedBackendHost                 string                             `json:"selected_backend_host,omitempty"`
	SelectedBackendURLPattern           string                             `json:"selected_backend_url_pattern,omitempty"`
	SelectedBackendWeight               int                                `json:"selected_backend_weight,omitempty"`
	SelectedBackendBucket               int                                `json:"selected_backend_bucket,omitempty"`
	SelectedBackendTotalWeight          int                                `json:"selected_backend_total_weight,omitempty"`
	RuntimeBackendMode                  string                             `json:"runtime_backend_mode,omitempty"`
	RuntimeBackendIndex                 int                                `json:"runtime_backend_index,omitempty"`
	RuntimeBackendHost                  string                             `json:"runtime_backend_host,omitempty"`
	RuntimeBackendURLPattern            string                             `json:"runtime_backend_url_pattern,omitempty"`
	RuntimeBackendWeight                int                                `json:"runtime_backend_weight,omitempty"`
	RuntimeBackendCircuitState          string                             `json:"runtime_backend_circuit_state,omitempty"`
	RuntimeBackendAvailable             bool                               `json:"runtime_backend_available,omitempty"`
	RuntimeBackendFallbackFromPreferred bool                               `json:"runtime_backend_fallback_from_preferred,omitempty"`
	RuntimeBackendFallbackReason        string                             `json:"runtime_backend_fallback_reason,omitempty"`
	BackendCandidates                   []RouteBackendCandidateExplanation `json:"backend_candidates,omitempty"`
	AccessOutcome                       string                             `json:"access_outcome,omitempty"`
	AccessReason                        string                             `json:"access_reason,omitempty"`
	AccessStrategyName                  string                             `json:"access_strategy_name,omitempty"`
	AccessStrategyType                  string                             `json:"access_strategy_type,omitempty"`
	AccessAuthorizationPolicy           string                             `json:"access_authorization_policy,omitempty"`
	AccessRequirements                  []string                           `json:"access_requirements,omitempty"`
	AccessNotes                         []string                           `json:"access_notes,omitempty"`
	AccessAudit                         *RouteAccessDecisionAudit          `json:"access_audit,omitempty"`
	StripPath                           bool                               `json:"strip_path"`
	URLPattern                          string                             `json:"url_pattern,omitempty"`
	Enabled                             bool                               `json:"enabled"`
	AvailableIdentityProjectionPresets  []string                           `json:"available_identity_projection_presets,omitempty"`
	AppliedIdentityProjectionPresets    []RoutePolicyPresetStep            `json:"applied_identity_projection_presets,omitempty"`
	EffectiveIdentityProjection         map[string]interface{}             `json:"effective_identity_projection,omitempty"`
	IdentityProjectionFieldSources      map[string]string                  `json:"identity_projection_field_sources,omitempty"`
	Route                               config.RouterConfig                `json:"-"`
	PolicyInspection                    RoutePolicyInspection              `json:"-"`
}

type RouteSimulationPrincipal struct {
	Source   string            `json:"source,omitempty"`
	Subject  string            `json:"subject,omitempty"`
	Issuer   string            `json:"issuer,omitempty"`
	ClientID string            `json:"client_id,omitempty"`
	Tenant   string            `json:"tenant,omitempty"`
	Roles    []string          `json:"roles,omitempty"`
	Groups   []string          `json:"groups,omitempty"`
	Scopes   []string          `json:"scopes,omitempty"`
	Audience []string          `json:"audience,omitempty"`
	Custom   map[string]string `json:"custom,omitempty"`
}

func ExplainRouteSimulation(cfg *config.Config, options RouteSimulationOptions) (*RouteSimulationResult, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config is required")
	}

	method := strings.ToUpper(strings.TrimSpace(options.Method))
	if method == "" {
		method = http.MethodGet
	}
	bucketKey := strings.TrimSpace(options.BucketKey)
	options.Method = method
	options.BucketKey = bucketKey
	result := &RouteSimulationResult{
		SampleMethod:    method,
		SamplePath:      options.Path,
		SampleHeaders:   cloneRouteSimulationHeaders(options.Headers),
		BucketKey:       bucketKey,
		SamplePrincipal: SummarizeRouteSimulationPrincipal(options.Principal),
		Routes:          make([]RouteSimulationDecision, 0),
	}

	explanations := ExplainRouteMatches(cfg.GetAllRoutesFromServices(nil), method, options.Path, options.Headers, bucketKey)
	for _, explanation := range explanations {
		decision, err := explainRouteSimulationDecision(cfg, explanation, options)
		if err != nil {
			return nil, err
		}
		result.Routes = append(result.Routes, decision)
	}

	return result, nil
}

func explainRouteSimulationDecision(cfg *config.Config, explanation RouteMatchExplanation, options RouteSimulationOptions) (RouteSimulationDecision, error) {
	route := explanation.Route
	decision := RouteSimulationDecision{
		Route:            route,
		RouteName:        route.Name,
		ServiceName:      route.ServiceName,
		RoutePath:        route.Path,
		RequestPath:      options.Path,
		Selected:         explanation.Selected,
		SpecificityScore: explanation.Score,
		MatchReason:      explanation.MatchReason,
		StripPath:        route.StripPath,
		Enabled:          route.IsEnabled(),
		Destination:      route.ServiceHost,
	}
	if decision.RouteName == "" {
		decision.RouteName = route.Path
	}
	if len(route.Backends) > 0 {
		decision.URLPattern = route.Backends[0].URLPattern
	}

	decision.Matched = explanation.MatchReason == "matched" || explanation.MatchReason == "selected"
	if !decision.Matched {
		return decision, nil
	}

	decision.RouteVars = explanation.Vars
	if backendSelection := ExplainRouteBackendSelection(route, options.BucketKey); backendSelection != nil {
		applyRouteSimulationBackendSelection(&decision, backendSelection, options.ConfigRuntimeBackends)
	}
	decision.BackendCandidates = ExplainRouteBackendCandidates(route, options.BucketKey)

	service := config.Service{
		Name: route.ServiceName,
		Host: route.ServiceHost,
	}
	proxiedPath, err := ComputeProxiedPath(&service, route, options.Path, explanation.Vars)
	if err != nil {
		return RouteSimulationDecision{}, fmt.Errorf("failed to compute proxied path for route %s: %w", route.Path, err)
	}
	decision.ProxiedPath = proxiedPath

	inspection := InspectResolvedRoutePolicy(route, options.Method, options.PolicyBucketKey)
	decision.PolicyInspection = inspection
	decision.AvailableIdentityProjectionPresets = inspection.AvailableIdentityProjectionPresets
	decision.AppliedIdentityProjectionPresets = inspection.AppliedIdentityProjectionPresets
	decision.EffectiveIdentityProjection = inspection.EffectiveIdentityProjection
	decision.IdentityProjectionFieldSources = inspection.IdentityProjectionFieldSources

	principal := options.Principal
	if options.PrincipalForRoute != nil {
		principal = options.PrincipalForRoute(route, options.Principal)
	}
	access := ExplainRouteAccessWithPrincipal(cfg, route, principal)
	decision.AccessOutcome = access.Outcome
	decision.AccessReason = access.Reason
	decision.AccessStrategyName = access.StrategyName
	decision.AccessStrategyType = access.StrategyType
	decision.AccessAuthorizationPolicy = access.AuthorizationPolicy
	decision.AccessRequirements = cloneRouteSimulationStrings(access.Requirements)
	decision.AccessNotes = cloneRouteSimulationStrings(access.Notes)
	decision.AccessAudit = access.Audit

	return decision, nil
}

func (decision RouteSimulationDecision) SelectedBackendCandidate() *RouteBackendCandidateExplanation {
	for _, candidate := range decision.BackendCandidates {
		if candidate.Selected {
			selected := candidate
			return &selected
		}
	}
	if decision.SelectedBackendHost == "" &&
		decision.SelectedBackendURLPattern == "" &&
		decision.SelectedBackendWeight == 0 {
		return nil
	}
	return &RouteBackendCandidateExplanation{
		Mode:            "config_only",
		EvaluationOrder: 0,
		Index:           decision.SelectedBackendIndex,
		EffectiveHost:   decision.SelectedBackendHost,
		URLPattern:      decision.SelectedBackendURLPattern,
		Weight:          decision.SelectedBackendWeight,
		Available:       true,
		Preferred:       true,
		Selected:        true,
		Reason:          "selected_config",
	}
}

func applyRouteSimulationBackendSelection(decision *RouteSimulationDecision, backendSelection *RouteBackendExplanation, includeConfigRuntime bool) {
	decision.SelectedBackendIndex = backendSelection.SelectedIndex
	decision.SelectedBackendHost = backendSelection.EffectiveHost
	decision.SelectedBackendURLPattern = backendSelection.URLPattern
	decision.SelectedBackendWeight = backendSelection.Weight
	decision.SelectedBackendBucket = backendSelection.Bucket
	decision.SelectedBackendTotalWeight = backendSelection.TotalWeight
	if !includeConfigRuntime {
		return
	}
	decision.RuntimeBackendMode = "config_only"
	decision.RuntimeBackendIndex = backendSelection.SelectedIndex
	decision.RuntimeBackendHost = backendSelection.EffectiveHost
	decision.RuntimeBackendURLPattern = backendSelection.URLPattern
	decision.RuntimeBackendWeight = backendSelection.Weight
}

func SummarizeRouteSimulationPrincipal(principal *authcontext.Principal) *RouteSimulationPrincipal {
	if principal == nil {
		return nil
	}
	summary := &RouteSimulationPrincipal{
		Source:   principal.Source,
		Subject:  principal.Subject,
		Issuer:   principal.Issuer,
		ClientID: principal.ClientID,
		Roles:    cloneRouteSimulationStrings(principal.Roles),
		Groups:   cloneRouteSimulationStrings(principal.Groups),
		Scopes:   cloneRouteSimulationStrings(principal.Scopes),
		Audience: cloneRouteSimulationStrings(principal.Audience),
	}
	if len(principal.Custom) > 0 {
		summary.Custom = make(map[string]string, len(principal.Custom))
		for key, value := range principal.Custom {
			summary.Custom[key] = value
		}
		summary.Tenant = principal.Custom["tenant"]
	}
	return summary
}

func cloneRouteSimulationHeaders(headers http.Header) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	cloned := make(map[string][]string, len(headers))
	for key, values := range headers {
		cloned[key] = append([]string(nil), values...)
	}
	return cloned
}

func cloneRouteSimulationStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}
