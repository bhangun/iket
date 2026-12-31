package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/bhangun/iket/pkg/core/gateway"
)

func printSimulationResult(originalInput, ignoredQuery string, result simulateResponse, showAll bool) error {
	matched := make([]simulateRouteDecision, 0)
	unmatched := make([]simulateRouteDecision, 0)
	for _, route := range result.Routes {
		if route.Matched {
			matched = append(matched, route)
			continue
		}
		unmatched = append(unmatched, route)
	}

	fmt.Printf("Simulation input: %s\n", originalInput)
	fmt.Printf("Method: %s\n", strings.ToUpper(result.SampleMethod))
	fmt.Printf("Gateway path: %s\n", result.SamplePath)
	if len(result.SampleHeaders) > 0 {
		fmt.Printf("Headers: %s\n", formatSimulationHeaders(result.SampleHeaders))
	}
	if strings.TrimSpace(result.BucketKey) != "" {
		fmt.Printf("Bucket key: %s\n", result.BucketKey)
	}
	if result.SamplePrincipal != nil {
		fmt.Printf("Sample principal: %s\n", formatSimulationPrincipal(*result.SamplePrincipal))
	}
	if ignoredQuery != "" {
		fmt.Printf("Ignored query string: %s\n", ignoredQuery)
	}
	fmt.Println("Upstream request sent: no")
	fmt.Println()

	if len(matched) == 0 {
		fmt.Println("Result: no route matched this request.")
		if len(unmatched) > 0 {
			sort.SliceStable(unmatched, func(i, j int) bool {
				return unmatched[i].SpecificityScore > unmatched[j].SpecificityScore
			})
			fmt.Println()
			fmt.Println("Closest evaluated routes:")
			for i, route := range unmatched {
				if i >= 3 {
					break
				}
				fmt.Printf("%d. %s [%s] -> %s (%s, score=%d)\n", i+1, firstNonEmpty(route.RouteName, route.RoutePath), route.ServiceName, route.RoutePath, route.MatchReason, route.SpecificityScore)
			}
		}
		return nil
	}

	sort.SliceStable(matched, func(i, j int) bool {
		return simulateRouteSpecificityScore(matched[i]) > simulateRouteSpecificityScore(matched[j])
	})

	selected := matched[0]
	if !selected.Enabled {
		fmt.Println("Result: a route pattern matches, but the selected route is disabled.")
	} else {
		fmt.Println("Result: request would be accepted by the selected route.")
	}
	fmt.Println()

	printSimulatedRoute("Selected route", selected)
	if len(matched) > 1 {
		fmt.Printf("Other matching routes: %d\n", len(matched)-1)
	}
	if showAll && len(matched) > 1 {
		fmt.Println()
		fmt.Println("All matching routes:")
		for i, route := range matched {
			fmt.Printf("%d. %s [%s] -> %s (%s, score=%d)\n", i+1, firstNonEmpty(route.RouteName, route.RoutePath), route.ServiceName, route.RoutePath, route.MatchReason, route.SpecificityScore)
		}
	}
	if showAll && len(unmatched) > 0 {
		sort.SliceStable(unmatched, func(i, j int) bool {
			return unmatched[i].SpecificityScore > unmatched[j].SpecificityScore
		})
		fmt.Println()
		fmt.Println("Non-selected evaluated routes:")
		for i, route := range unmatched {
			fmt.Printf("%d. %s [%s] -> %s (%s, score=%d)\n", i+1, firstNonEmpty(route.RouteName, route.RoutePath), route.ServiceName, route.RoutePath, route.MatchReason, route.SpecificityScore)
		}
	}

	if !selected.Enabled {
		return nil
	}
	fmt.Println()
	fmt.Printf("Would proxy to: %s%s\n", selected.Destination, selected.ProxiedPath)
	printSimulationIdentityProjection(selected)
	printSimulationAccess(selected)
	if showAll {
		printSimulationBackendCandidates(selected)
	}
	return nil
}

func printSimulatedRoute(label string, route simulateRouteDecision) {
	fmt.Printf("%s:\n", label)
	fmt.Printf("  service: %s\n", route.ServiceName)
	fmt.Printf("  route: %s\n", firstNonEmpty(route.RouteName, route.RoutePath))
	fmt.Printf("  route_path: %s\n", route.RoutePath)
	fmt.Printf("  match_reason: %s\n", route.MatchReason)
	fmt.Printf("  specificity_score: %d\n", route.SpecificityScore)
	fmt.Printf("  enabled: %t\n", route.Enabled)
	fmt.Printf("  strip_path: %t\n", route.StripPath)
	if route.URLPattern != "" {
		fmt.Printf("  url_pattern: %s\n", route.URLPattern)
	}
	if len(route.RouteVars) > 0 {
		fmt.Printf("  route_vars: %s\n", formatVars(route.RouteVars))
	}
	if route.ProxiedPath != "" {
		fmt.Printf("  proxied_path: %s\n", route.ProxiedPath)
	}
	if route.Destination != "" {
		fmt.Printf("  upstream: %s\n", route.Destination)
	}
	if route.SelectedBackendHost != "" {
		fmt.Printf("  selected_backend: #%d host=%s weight=%d", route.SelectedBackendIndex, route.SelectedBackendHost, route.SelectedBackendWeight)
		if route.SelectedBackendURLPattern != "" {
			fmt.Printf(" url_pattern=%s", route.SelectedBackendURLPattern)
		}
		if route.SelectedBackendTotalWeight > 0 {
			fmt.Printf(" bucket=%d/%d", route.SelectedBackendBucket, route.SelectedBackendTotalWeight)
		}
		fmt.Println()
	}
	if route.RuntimeBackendHost != "" && route.RuntimeBackendMode != "" {
		fmt.Printf("  runtime_backend: mode=%s #%d host=%s weight=%d", route.RuntimeBackendMode, route.RuntimeBackendIndex, route.RuntimeBackendHost, route.RuntimeBackendWeight)
		if route.RuntimeBackendURLPattern != "" {
			fmt.Printf(" url_pattern=%s", route.RuntimeBackendURLPattern)
		}
		if route.RuntimeBackendCircuitState != "" {
			fmt.Printf(" circuit=%s", route.RuntimeBackendCircuitState)
		}
		if route.RuntimeBackendFallbackFromPreferred {
			fmt.Printf(" fallback=true reason=%s", route.RuntimeBackendFallbackReason)
		}
		fmt.Println()
	}
}

func printSimulationIdentityProjection(route simulateRouteDecision) {
	if len(route.EffectiveIdentityProjection) == 0 {
		return
	}

	fmt.Println("Identity projection:")
	if len(route.AvailableIdentityProjectionPresets) > 0 {
		fmt.Printf("  available_presets: %s\n", strings.Join(route.AvailableIdentityProjectionPresets, ", "))
	}
	if len(route.AppliedIdentityProjectionPresets) > 0 {
		parts := make([]string, 0, len(route.AppliedIdentityProjectionPresets))
		for _, step := range route.AppliedIdentityProjectionPresets {
			parts = append(parts, fmt.Sprintf("%s (%s)", step.Name, step.Layer))
		}
		fmt.Printf("  applied_presets: %s\n", strings.Join(parts, " -> "))
	}

	fields := sortedInterfaceMapKeys(route.EffectiveIdentityProjection)
	for _, field := range fields {
		source := strings.TrimSpace(route.IdentityProjectionFieldSources[field])
		if source == "" {
			source = "unknown"
		}
		fmt.Printf("  %s: %v [%s]\n", field, route.EffectiveIdentityProjection[field], source)
	}
}

func printSimulationAccess(route simulateRouteDecision) {
	access := gateway.NormalizeRouteAccessExplanation(gateway.RouteAccessExplanation{
		Outcome:             route.AccessOutcome,
		Reason:              route.AccessReason,
		StrategyName:        route.AccessStrategyName,
		StrategyType:        route.AccessStrategyType,
		AuthorizationPolicy: route.AccessAuthorizationPolicy,
		Requirements:        route.AccessRequirements,
		Notes:               route.AccessNotes,
		Audit:               route.AccessAudit,
	})

	fmt.Println("Access evaluation:")
	fmt.Printf("  outcome: %s\n", access.Outcome)
	fmt.Printf("  reason: %s\n", access.Reason)
	if access.StrategyName != "" {
		fmt.Printf("  strategy: %s", access.StrategyName)
		if access.StrategyType != "" {
			fmt.Printf(" (%s)", access.StrategyType)
		}
		fmt.Println()
	}
	if access.AuthorizationPolicy != "" {
		fmt.Printf("  authorization_policy: %s\n", access.AuthorizationPolicy)
	}
	if access.Audit != nil {
		fmt.Printf("  authenticated: %t\n", access.Audit.Authenticated)
		if principal := formatRouteAccessAuditPrincipal(access.Audit.Principal); principal != "" {
			fmt.Printf("  principal: %s\n", principal)
		}
	}
	if len(access.Requirements) > 0 {
		fmt.Printf("  requirements: %s\n", strings.Join(access.Requirements, " | "))
	}
	if len(access.Notes) > 0 {
		fmt.Printf("  notes: %s\n", strings.Join(access.Notes, " | "))
	}
}

func printSimulationBackendCandidates(route simulateRouteDecision) {
	if len(route.BackendCandidates) == 0 {
		return
	}

	fmt.Println("Backend candidates:")
	for _, candidate := range route.BackendCandidates {
		parts := []string{
			fmt.Sprintf("  %d. mode=%s", candidate.EvaluationOrder+1, candidate.Mode),
			fmt.Sprintf("index=%d", candidate.Index),
			fmt.Sprintf("host=%s", candidate.EffectiveHost),
			fmt.Sprintf("weight=%d", candidate.Weight),
		}
		if candidate.URLPattern != "" {
			parts = append(parts, fmt.Sprintf("url_pattern=%s", candidate.URLPattern))
		}
		if candidate.CircuitState != "" {
			parts = append(parts, fmt.Sprintf("circuit=%s", candidate.CircuitState))
		}
		if candidate.Preferred {
			parts = append(parts, "preferred=true")
		}
		if candidate.Selected {
			parts = append(parts, "selected=true")
		}
		if candidate.Reason != "" {
			parts = append(parts, fmt.Sprintf("reason=%s", candidate.Reason))
		}
		fmt.Println(strings.Join(parts, " "))
	}
}

func formatRouteAccessAuditPrincipal(principal *gateway.RouteAccessDecisionPrincipalAudit) string {
	if principal == nil {
		return ""
	}
	parts := make([]string, 0)
	if principal.Source != "" {
		parts = append(parts, "source="+principal.Source)
	}
	if principal.Subject != "" {
		parts = append(parts, "subject="+principal.Subject)
	}
	if principal.UserID != "" && principal.UserID != principal.Subject {
		parts = append(parts, "user_id="+principal.UserID)
	}
	if principal.Username != "" {
		parts = append(parts, "username="+principal.Username)
	}
	if principal.ClientID != "" {
		parts = append(parts, "client_id="+principal.ClientID)
	}
	if principal.Issuer != "" {
		parts = append(parts, "issuer="+principal.Issuer)
	}
	if principal.Tenant != "" {
		parts = append(parts, "tenant="+principal.Tenant)
	}
	if len(principal.Roles) > 0 {
		parts = append(parts, "roles="+strings.Join(principal.Roles, ","))
	}
	if len(principal.Groups) > 0 {
		parts = append(parts, "groups="+strings.Join(principal.Groups, ","))
	}
	if len(principal.Scopes) > 0 {
		parts = append(parts, "scopes="+strings.Join(principal.Scopes, ","))
	}
	return strings.Join(parts, " ")
}

func formatSimulationPrincipal(principal simulatePrincipalSummary) string {
	parts := make([]string, 0)
	if principal.Source != "" {
		parts = append(parts, "source="+principal.Source)
	}
	if principal.Subject != "" {
		parts = append(parts, "subject="+principal.Subject)
	}
	if principal.Issuer != "" {
		parts = append(parts, "issuer="+principal.Issuer)
	}
	if principal.ClientID != "" {
		parts = append(parts, "client_id="+principal.ClientID)
	}
	if principal.Tenant != "" {
		parts = append(parts, "tenant="+principal.Tenant)
	}
	if len(principal.Roles) > 0 {
		parts = append(parts, "roles="+strings.Join(principal.Roles, ","))
	}
	if len(principal.Groups) > 0 {
		parts = append(parts, "groups="+strings.Join(principal.Groups, ","))
	}
	if len(principal.Scopes) > 0 {
		parts = append(parts, "scopes="+strings.Join(principal.Scopes, ","))
	}
	if len(principal.Audience) > 0 {
		parts = append(parts, "audience="+strings.Join(principal.Audience, ","))
	}
	if len(principal.Custom) > 0 {
		keys := make([]string, 0, len(principal.Custom))
		for key := range principal.Custom {
			if strings.EqualFold(strings.TrimSpace(key), "tenant") {
				continue
			}
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			parts = append(parts, "attr."+key+"="+principal.Custom[key])
		}
	}
	return strings.Join(parts, " ")
}
