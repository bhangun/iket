package main

import (
	"net/http"
	"strings"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/gateway"
)

type identityProviderRouteContractOptions struct {
	ProviderName                  string
	RoutePath                     string
	RouteMethod                   string
	RouteHeaders                  http.Header
	RouteBucketKey                string
	CompareRoutePath              string
	CompareRouteMethod            string
	CompareRouteHeaders           http.Header
	CompareRouteBucketKey         string
	Principal                     *simulatePrincipalSummary
	ComparePrincipal              *simulatePrincipalSummary
	BearerToken                   string
	LiveTokenIntrospection        bool
	CompareBearerToken            string
	CompareLiveTokenIntrospection bool
}

type identityProviderRouteContractResult struct {
	Principal                     *simulatePrincipalSummary
	ComparePrincipal              *simulatePrincipalSummary
	RoutePath                     string
	RouteMethod                   string
	RouteHeaders                  map[string][]string
	RouteBucketKey                string
	RouteMatched                  *bool
	RouteMatchReason              string
	CompareRoutePath              string
	CompareRouteMethod            string
	CompareRouteHeaders           map[string][]string
	CompareRouteBucketKey         string
	ComparedRouteMatched          *bool
	ComparedRouteMatchReason      string
	RouteAccessOutcome            string
	RouteAccessReason             string
	RouteAccessAudit              *gateway.RouteAccessDecisionAudit
	ComparedRouteAccessOutcome    string
	ComparedRouteAccessReason     string
	ComparedRouteAccessAudit      *gateway.RouteAccessDecisionAudit
	ProjectedHeaders              map[string][]string
	ComparedProjectedHeaders      map[string][]string
	RoutePolicyInspection         *gateway.RoutePolicyInspection
	ComparedRoutePolicyInspection *gateway.RoutePolicyInspection
	SelectedBackend               *simulateBackendCandidate
	ComparedSelectedBackend       *simulateBackendCandidate
	BackendCandidates             []simulateBackendCandidate
	ComparedBackendCandidates     []simulateBackendCandidate
	RouteContractDiffs            []string
}

func inspectIdentityProviderRouteContract(cfg *iketconfig.Config, status *doctorStatus, opts identityProviderRouteContractOptions) identityProviderRouteContractResult {
	result := identityProviderRouteContractResult{
		Principal:             opts.Principal,
		ComparePrincipal:      opts.ComparePrincipal,
		RoutePath:             strings.TrimSpace(opts.RoutePath),
		RouteMethod:           strings.ToUpper(strings.TrimSpace(opts.RouteMethod)),
		RouteHeaders:          cloneHeaderMap(opts.RouteHeaders),
		RouteBucketKey:        strings.TrimSpace(opts.RouteBucketKey),
		CompareRoutePath:      strings.TrimSpace(opts.CompareRoutePath),
		CompareRouteMethod:    strings.ToUpper(strings.TrimSpace(opts.CompareRouteMethod)),
		CompareRouteHeaders:   cloneHeaderMap(opts.CompareRouteHeaders),
		CompareRouteBucketKey: strings.TrimSpace(opts.CompareRouteBucketKey),
	}
	if result.RouteMethod == "" {
		result.RouteMethod = http.MethodGet
	}
	if result.CompareRouteMethod == "" && result.CompareRoutePath != "" {
		result.CompareRouteMethod = http.MethodGet
	}
	if result.RoutePath == "" {
		return result
	}

	primaryPreview := evaluateIdentityProviderRoutePreview(cfg, opts.ProviderName, result.RoutePath, result.RouteMethod, opts.RouteHeaders, result.RouteBucketKey, result.Principal)
	if result.Principal == nil && strings.TrimSpace(opts.BearerToken) != "" {
		if resolvedSummary, noteMessages := deriveIdentityProviderPrincipalFromToken(cfg, primaryPreview, opts.BearerToken, opts.LiveTokenIntrospection); resolvedSummary != nil {
			result.Principal = resolvedSummary
			primaryPreview = evaluateIdentityProviderRoutePreview(cfg, opts.ProviderName, result.RoutePath, result.RouteMethod, opts.RouteHeaders, result.RouteBucketKey, result.Principal)
			for _, note := range noteMessages {
				status.addOK("%s", note)
			}
		} else {
			for _, note := range noteMessages {
				status.addWarn("%s", note)
			}
		}
	}
	applyPrimaryIdentityProviderRoutePreview(&result, primaryPreview)
	if primaryPreview.Matched {
		status.addOK("route contract preview resolved route %s %s", result.RouteMethod, result.RoutePath)
	} else {
		status.addWarn("route contract preview found no selected route for %s %s", result.RouteMethod, result.RoutePath)
	}

	if result.ComparePrincipal == nil && strings.TrimSpace(opts.CompareBearerToken) != "" {
		comparePreviewSeed := primaryPreview
		if result.CompareRoutePath != "" {
			comparePreviewSeed = evaluateIdentityProviderRoutePreview(cfg, opts.ProviderName, result.CompareRoutePath, result.CompareRouteMethod, opts.CompareRouteHeaders, result.CompareRouteBucketKey, nil)
		}
		if resolvedSummary, noteMessages := deriveIdentityProviderPrincipalFromToken(cfg, comparePreviewSeed, opts.CompareBearerToken, opts.CompareLiveTokenIntrospection); resolvedSummary != nil {
			result.ComparePrincipal = resolvedSummary
			for _, note := range noteMessages {
				status.addOK("%s", note)
			}
		} else {
			for _, note := range noteMessages {
				status.addWarn("%s", note)
			}
		}
	}

	secondaryPrincipal := result.ComparePrincipal
	if secondaryPrincipal == nil && result.CompareRoutePath != "" {
		secondaryPrincipal = result.Principal
	}
	if secondaryPrincipal == nil {
		return result
	}
	effectiveComparePath := result.RoutePath
	effectiveCompareMethod := result.RouteMethod
	effectiveCompareHeaders := opts.RouteHeaders
	effectiveCompareBucketKey := result.RouteBucketKey
	if result.CompareRoutePath != "" {
		effectiveComparePath = result.CompareRoutePath
		effectiveCompareMethod = result.CompareRouteMethod
		effectiveCompareHeaders = opts.CompareRouteHeaders
		effectiveCompareBucketKey = result.CompareRouteBucketKey
	}
	secondaryPreview := evaluateIdentityProviderRoutePreview(cfg, opts.ProviderName, effectiveComparePath, effectiveCompareMethod, effectiveCompareHeaders, effectiveCompareBucketKey, secondaryPrincipal)
	applyComparedIdentityProviderRoutePreview(&result, secondaryPreview)
	result.RouteContractDiffs = diffIdentityProviderRouteContract(result.RouteAccessOutcome, result.RouteAccessReason, result.ComparedRouteAccessOutcome, result.ComparedRouteAccessReason, result.ProjectedHeaders, result.ComparedProjectedHeaders, result.SelectedBackend, result.ComparedSelectedBackend, result.RoutePolicyInspection, result.ComparedRoutePolicyInspection, result.RoutePath, effectiveComparePath, result.RouteMethod, effectiveCompareMethod, result.RouteBucketKey, effectiveCompareBucketKey)
	if len(result.RouteContractDiffs) > 0 {
		status.addOK("route contract comparison produced %d changed field(s)", len(result.RouteContractDiffs))
	}
	if result.CompareRoutePath != "" {
		if secondaryPreview.Matched {
			status.addOK("comparison route contract preview resolved route %s %s", effectiveCompareMethod, effectiveComparePath)
		} else {
			status.addWarn("comparison route contract preview found no selected route for %s %s", effectiveCompareMethod, effectiveComparePath)
		}
	}
	return result
}

func applyPrimaryIdentityProviderRoutePreview(result *identityProviderRouteContractResult, preview identityProviderRoutePreview) {
	if result == nil {
		return
	}
	result.RouteMatched = &preview.Matched
	result.RouteMatchReason = preview.MatchReason
	result.RouteAccessOutcome = preview.AccessOutcome
	result.RouteAccessReason = preview.AccessReason
	result.RouteAccessAudit = preview.AccessAudit
	result.ProjectedHeaders = preview.ProjectedHeaders
	result.RoutePolicyInspection = preview.PolicyInspection
	result.SelectedBackend = preview.SelectedBackend
	result.BackendCandidates = preview.BackendCandidates
}

func applyComparedIdentityProviderRoutePreview(result *identityProviderRouteContractResult, preview identityProviderRoutePreview) {
	if result == nil {
		return
	}
	result.ComparedRouteMatched = &preview.Matched
	result.ComparedRouteMatchReason = preview.MatchReason
	result.ComparedRouteAccessOutcome = preview.AccessOutcome
	result.ComparedRouteAccessReason = preview.AccessReason
	result.ComparedRouteAccessAudit = preview.AccessAudit
	result.ComparedProjectedHeaders = preview.ProjectedHeaders
	result.ComparedRoutePolicyInspection = preview.PolicyInspection
	result.ComparedSelectedBackend = preview.SelectedBackend
	result.ComparedBackendCandidates = preview.BackendCandidates
}
