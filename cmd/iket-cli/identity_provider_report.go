package main

import (
	"fmt"
	"strings"

	"github.com/bhangun/iket/pkg/core/gateway"
)

func printIdentityProviderTestReport(report identityProviderTestReport) error {
	fmt.Printf("Identity provider test for %s\n", report.Name)
	fmt.Printf("source: %s\n", report.Source)
	if report.Type != "" {
		fmt.Printf("type: %s\n", report.Type)
	}
	if report.Issuer != "" {
		fmt.Printf("issuer: %s\n", report.Issuer)
	}
	if report.JWKSURI != "" {
		fmt.Printf("jwks_uri: %s\n", report.JWKSURI)
	}
	if report.IntrospectionURI != "" {
		fmt.Printf("introspection_uri: %s\n", report.IntrospectionURI)
	}
	if report.URL != "" {
		fmt.Printf("url: %s\n", report.URL)
	}
	if report.BaseDN != "" {
		fmt.Printf("base_dn: %s\n", report.BaseDN)
	}
	if report.UserFilter != "" {
		fmt.Printf("user_filter: %s\n", report.UserFilter)
	}
	if report.UserDNTemplate != "" {
		fmt.Printf("user_dn_template: %s\n", report.UserDNTemplate)
	}
	if report.GroupBaseDN != "" {
		fmt.Printf("group_base_dn: %s\n", report.GroupBaseDN)
	}
	if report.GroupFilter != "" {
		fmt.Printf("group_filter: %s\n", report.GroupFilter)
	}
	if report.StartTLS {
		fmt.Printf("start_tls: %t\n", report.StartTLS)
	}
	if report.LDAPUsername != "" {
		fmt.Printf("ldap_username: %s\n", report.LDAPUsername)
	}
	if len(report.Strategies) > 0 {
		fmt.Printf("strategies: %s\n", strings.Join(report.Strategies, ", "))
	}
	if report.ClaimMap != "" {
		fmt.Printf("claim_map: %s\n", report.ClaimMap)
	}
	if report.SampleClaimsFile != "" {
		fmt.Printf("sample_claims_file: %s\n", report.SampleClaimsFile)
	}
	if report.CompareClaimMap != "" {
		fmt.Printf("compare_claim_map: %s\n", report.CompareClaimMap)
	}
	if report.CompareSampleClaimsFile != "" {
		fmt.Printf("compare_sample_claims_file: %s\n", report.CompareSampleClaimsFile)
	}
	if report.AuthorizationPolicy != "" {
		fmt.Printf("authorization_policy: %s\n", report.AuthorizationPolicy)
	}
	if report.RoutePath != "" {
		fmt.Printf("route_path: %s\n", report.RoutePath)
		fmt.Printf("route_method: %s\n", report.RouteMethod)
		if len(report.RouteHeaders) > 0 {
			fmt.Printf("route_headers: %s\n", formatSimulationHeaders(report.RouteHeaders))
		}
		if report.RouteBucketKey != "" {
			fmt.Printf("route_bucket_key: %s\n", report.RouteBucketKey)
		}
	}
	if report.CompareRoutePath != "" {
		fmt.Printf("compare_route_path: %s\n", report.CompareRoutePath)
		fmt.Printf("compare_route_method: %s\n", report.CompareRouteMethod)
		if len(report.CompareRouteHeaders) > 0 {
			fmt.Printf("compare_route_headers: %s\n", formatSimulationHeaders(report.CompareRouteHeaders))
		}
		if report.CompareRouteBucketKey != "" {
			fmt.Printf("compare_route_bucket_key: %s\n", report.CompareRouteBucketKey)
		}
	}
	fmt.Printf("timeout: %s\n", report.Timeout)
	if report.NormalizedPrincipal != nil {
		fmt.Printf("normalized_principal: %s\n", formatSimulationPrincipal(*report.NormalizedPrincipal))
	}
	if report.LDAPBindPrincipal != nil {
		fmt.Printf("ldap_bind_principal: %s\n", formatSimulationPrincipal(*report.LDAPBindPrincipal))
	}
	if report.ComparedNormalizedPrincipal != nil {
		fmt.Printf("compared_normalized_principal: %s\n", formatSimulationPrincipal(*report.ComparedNormalizedPrincipal))
	}
	if report.AuthorizationAllowed != nil {
		fmt.Printf("authorization_allowed: %t\n", *report.AuthorizationAllowed)
	}
	if report.ComparedAuthorizationAllowed != nil {
		fmt.Printf("compared_authorization_allowed: %t\n", *report.ComparedAuthorizationAllowed)
	}
	if report.RouteMatched != nil {
		fmt.Printf("route_matched: %t\n", *report.RouteMatched)
	}
	if report.RouteMatchReason != "" {
		fmt.Printf("route_match_reason: %s\n", report.RouteMatchReason)
	}
	if report.ComparedRouteMatched != nil {
		fmt.Printf("compared_route_matched: %t\n", *report.ComparedRouteMatched)
	}
	if report.ComparedRouteMatchReason != "" {
		fmt.Printf("compared_route_match_reason: %s\n", report.ComparedRouteMatchReason)
	}
	if report.RouteAccessOutcome != "" {
		fmt.Printf("route_access_outcome: %s\n", report.RouteAccessOutcome)
	}
	if report.RouteAccessReason != "" {
		fmt.Printf("route_access_reason: %s\n", report.RouteAccessReason)
	}
	if report.RouteAccessAudit != nil {
		fmt.Printf("route_access_authenticated: %t\n", report.RouteAccessAudit.Authenticated)
		if principal := formatRouteAccessAuditPrincipal(report.RouteAccessAudit.Principal); principal != "" {
			fmt.Printf("route_access_principal: %s\n", principal)
		}
	}
	if report.ComparedRouteAccessOutcome != "" {
		fmt.Printf("compared_route_access_outcome: %s\n", report.ComparedRouteAccessOutcome)
	}
	if report.ComparedRouteAccessReason != "" {
		fmt.Printf("compared_route_access_reason: %s\n", report.ComparedRouteAccessReason)
	}
	if report.ComparedRouteAccessAudit != nil {
		fmt.Printf("compared_route_access_authenticated: %t\n", report.ComparedRouteAccessAudit.Authenticated)
		if principal := formatRouteAccessAuditPrincipal(report.ComparedRouteAccessAudit.Principal); principal != "" {
			fmt.Printf("compared_route_access_principal: %s\n", principal)
		}
	}
	if len(report.ProjectedHeaders) > 0 {
		fmt.Printf("projected_headers: %s\n", formatSimulationHeaders(report.ProjectedHeaders))
	}
	if len(report.ComparedProjectedHeaders) > 0 {
		fmt.Printf("compared_projected_headers: %s\n", formatSimulationHeaders(report.ComparedProjectedHeaders))
	}
	if report.RoutePolicyInspection != nil {
		if len(report.RoutePolicyInspection.AvailableIdentityProjectionPresets) > 0 {
			fmt.Printf("available_identity_projection_presets: %s\n", strings.Join(report.RoutePolicyInspection.AvailableIdentityProjectionPresets, ", "))
		}
		if len(report.RoutePolicyInspection.AppliedIdentityProjectionPresets) > 0 {
			fmt.Printf("applied_identity_projection_presets: %s\n", formatRoutePolicyPresetSteps(report.RoutePolicyInspection.AppliedIdentityProjectionPresets))
		}
		if len(report.RoutePolicyInspection.IdentityProjectionFieldSources) > 0 {
			fmt.Printf("identity_projection_field_sources: %s\n", formatStringMap(report.RoutePolicyInspection.IdentityProjectionFieldSources))
		}
	}
	if report.SelectedBackend != nil {
		fmt.Printf("selected_backend: index=%d host=%s pattern=%s weight=%d\n", report.SelectedBackend.Index, report.SelectedBackend.EffectiveHost, report.SelectedBackend.URLPattern, report.SelectedBackend.Weight)
	}
	if report.ComparedSelectedBackend != nil {
		fmt.Printf("compared_selected_backend: index=%d host=%s pattern=%s weight=%d\n", report.ComparedSelectedBackend.Index, report.ComparedSelectedBackend.EffectiveHost, report.ComparedSelectedBackend.URLPattern, report.ComparedSelectedBackend.Weight)
	}
	if len(report.BackendCandidates) > 0 {
		fmt.Printf("backend_candidates: %s\n", formatBackendCandidates(report.BackendCandidates))
	}
	if len(report.ComparedBackendCandidates) > 0 {
		fmt.Printf("compared_backend_candidates: %s\n", formatBackendCandidates(report.ComparedBackendCandidates))
	}
	if len(report.RouteContractDiffs) > 0 {
		fmt.Printf("route_contract_diffs: %s\n", strings.Join(report.RouteContractDiffs, "; "))
	}
	if len(report.NormalizationDiffs) > 0 {
		fmt.Printf("normalization_diffs: %s\n", strings.Join(report.NormalizationDiffs, "; "))
	}
	fmt.Println()
	for _, check := range report.Checks {
		level := strings.ToUpper(check.Level)
		if level == "" {
			level = "INFO"
		}
		fmt.Printf("%-5s %s\n", level, check.Message)
	}
	fmt.Println()
	fmt.Printf("Summary: %d ok, %d warnings, %d failures\n", report.OK, report.Warnings, report.Failures)
	if report.Failures > 0 {
		return fmt.Errorf("identity-provider-test found %d failure(s)", report.Failures)
	}
	return nil
}

func formatRoutePolicyPresetSteps(steps []gateway.RoutePolicyPresetStep) string {
	if len(steps) == 0 {
		return ""
	}
	parts := make([]string, 0, len(steps))
	for _, step := range steps {
		label := strings.TrimSpace(step.Name)
		if label == "" {
			label = "<unnamed>"
		}
		if layer := strings.TrimSpace(step.Layer); layer != "" {
			label += "@" + layer
		}
		if len(step.Fields) > 0 {
			label += "[" + strings.Join(step.Fields, ",") + "]"
		}
		parts = append(parts, label)
	}
	return strings.Join(parts, "; ")
}

func formatBackendCandidates(candidates []simulateBackendCandidate) string {
	if len(candidates) == 0 {
		return ""
	}
	parts := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		parts = append(parts, fmt.Sprintf("#%d host=%s weight=%d reason=%s", candidate.Index, candidate.EffectiveHost, candidate.Weight, candidate.Reason))
	}
	return strings.Join(parts, "; ")
}
