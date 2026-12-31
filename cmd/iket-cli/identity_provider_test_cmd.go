package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	iketconfig "github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
	"github.com/bhangun/iket/pkg/core/gateway"
	"gopkg.in/yaml.v3"
)

type identityProviderTestReport struct {
	Name                          string                            `json:"name"`
	Source                        string                            `json:"source"`
	Type                          string                            `json:"type,omitempty"`
	Issuer                        string                            `json:"issuer,omitempty"`
	JWKSURI                       string                            `json:"jwks_uri,omitempty"`
	IntrospectionURI              string                            `json:"introspection_uri,omitempty"`
	URL                           string                            `json:"url,omitempty"`
	BaseDN                        string                            `json:"base_dn,omitempty"`
	UserFilter                    string                            `json:"user_filter,omitempty"`
	UserDNTemplate                string                            `json:"user_dn_template,omitempty"`
	GroupBaseDN                   string                            `json:"group_base_dn,omitempty"`
	GroupFilter                   string                            `json:"group_filter,omitempty"`
	StartTLS                      bool                              `json:"start_tls,omitempty"`
	LDAPUsername                  string                            `json:"ldap_username,omitempty"`
	LDAPBindPrincipal             *simulatePrincipalSummary         `json:"ldap_bind_principal,omitempty"`
	Strategies                    []string                          `json:"strategies,omitempty"`
	ClaimMap                      string                            `json:"claim_map,omitempty"`
	SampleClaimsFile              string                            `json:"sample_claims_file,omitempty"`
	NormalizedPrincipal           *simulatePrincipalSummary         `json:"normalized_principal,omitempty"`
	CompareClaimMap               string                            `json:"compare_claim_map,omitempty"`
	CompareSampleClaimsFile       string                            `json:"compare_sample_claims_file,omitempty"`
	ComparedNormalizedPrincipal   *simulatePrincipalSummary         `json:"compared_normalized_principal,omitempty"`
	NormalizationDiffs            []string                          `json:"normalization_diffs,omitempty"`
	AuthorizationPolicy           string                            `json:"authorization_policy,omitempty"`
	AuthorizationAllowed          *bool                             `json:"authorization_allowed,omitempty"`
	ComparedAuthorizationAllowed  *bool                             `json:"compared_authorization_allowed,omitempty"`
	RoutePath                     string                            `json:"route_path,omitempty"`
	RouteMethod                   string                            `json:"route_method,omitempty"`
	RouteHeaders                  map[string][]string               `json:"route_headers,omitempty"`
	RouteBucketKey                string                            `json:"route_bucket_key,omitempty"`
	RouteMatched                  *bool                             `json:"route_matched,omitempty"`
	RouteMatchReason              string                            `json:"route_match_reason,omitempty"`
	CompareRoutePath              string                            `json:"compare_route_path,omitempty"`
	CompareRouteMethod            string                            `json:"compare_route_method,omitempty"`
	CompareRouteHeaders           map[string][]string               `json:"compare_route_headers,omitempty"`
	CompareRouteBucketKey         string                            `json:"compare_route_bucket_key,omitempty"`
	ComparedRouteMatched          *bool                             `json:"compared_route_matched,omitempty"`
	ComparedRouteMatchReason      string                            `json:"compared_route_match_reason,omitempty"`
	RouteAccessOutcome            string                            `json:"route_access_outcome,omitempty"`
	RouteAccessReason             string                            `json:"route_access_reason,omitempty"`
	RouteAccessAudit              *gateway.RouteAccessDecisionAudit `json:"route_access_audit,omitempty"`
	ComparedRouteAccessOutcome    string                            `json:"compared_route_access_outcome,omitempty"`
	ComparedRouteAccessReason     string                            `json:"compared_route_access_reason,omitempty"`
	ComparedRouteAccessAudit      *gateway.RouteAccessDecisionAudit `json:"compared_route_access_audit,omitempty"`
	ProjectedHeaders              map[string][]string               `json:"projected_headers,omitempty"`
	ComparedProjectedHeaders      map[string][]string               `json:"compared_projected_headers,omitempty"`
	RoutePolicyInspection         *gateway.RoutePolicyInspection    `json:"route_policy_inspection,omitempty"`
	ComparedRoutePolicyInspection *gateway.RoutePolicyInspection    `json:"compared_route_policy_inspection,omitempty"`
	SelectedBackend               *simulateBackendCandidate         `json:"selected_backend,omitempty"`
	ComparedSelectedBackend       *simulateBackendCandidate         `json:"compared_selected_backend,omitempty"`
	BackendCandidates             []simulateBackendCandidate        `json:"backend_candidates,omitempty"`
	ComparedBackendCandidates     []simulateBackendCandidate        `json:"compared_backend_candidates,omitempty"`
	RouteContractDiffs            []string                          `json:"route_contract_diffs,omitempty"`
	Timeout                       string                            `json:"timeout"`
	OK                            int                               `json:"ok"`
	Warnings                      int                               `json:"warnings"`
	Failures                      int                               `json:"failures"`
	Success                       bool                              `json:"success"`
	Checks                        []doctorCheck                     `json:"checks"`
}

func loadConfigForIdentityProviderTest(configPath string) (*iketconfig.Config, string, error) {
	if strings.TrimSpace(configPath) != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return nil, "", fmt.Errorf("failed to read local config: %w", err)
		}
		var cfg iketconfig.Config
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return nil, "", fmt.Errorf("failed to parse local config: %w", err)
		}
		return &cfg, "local_config", nil
	}

	resp, err := apiClient.Do("GET", "/api/v1/gateway/config", nil)
	if err != nil {
		return nil, "", err
	}
	var cfg iketconfig.Config
	if err := json.Unmarshal(resp, &cfg); err != nil {
		return nil, "", fmt.Errorf("failed to parse remote gateway config: %w", err)
	}
	return &cfg, "active_context", nil
}

func inspectIdentityProvider(cfg *iketconfig.Config, providerName, source, claimMapOverride, sampleClaimsFile string, sampleClaims map[string]interface{}, sampleBearerToken string, sampleLiveTokenIntrospection bool, compareClaimMapOverride, compareSampleClaimsFile string, compareSampleClaims map[string]interface{}, compareBearerToken string, compareLiveTokenIntrospection bool, authorizationPolicyName, routePath, routeMethod string, routeHeaders http.Header, routeBucketKey, compareRoutePath, compareRouteMethod string, compareRouteHeaders http.Header, compareRouteBucketKey string, ldapBindUsername, ldapBindPasswordRef string, timeout time.Duration) (identityProviderTestReport, error) {
	if cfg == nil {
		return identityProviderTestReport{}, fmt.Errorf("nil config")
	}
	name := strings.TrimSpace(providerName)
	if name == "" {
		return identityProviderTestReport{}, fmt.Errorf("provider name is required")
	}
	provider, ok := cfg.Identity.Providers[name]
	if !ok {
		return identityProviderTestReport{}, fmt.Errorf("identity provider %q not found", name)
	}

	status := &doctorStatus{}
	status.addOK("identity provider %q configured (type=%s)", name, strings.TrimSpace(provider.Type))

	strategyUsage := identityProviderStrategyUsage(cfg.Auth)
	strategies := append([]string(nil), strategyUsage[name]...)
	if len(strategies) > 0 {
		status.lines = append(status.lines, "INFO used by strategies: "+strings.Join(strategies, ", "))
	}

	client := &http.Client{Timeout: timeout}
	if ref := strings.TrimSpace(provider.ClientSecretRef); ref != "" {
		if _, err := iketconfig.ResolveSecretRef(ref); err != nil {
			status.addFail("secret ref could not be resolved: %v", err)
		} else {
			status.addOK("secret ref resolved successfully")
		}
	}
	if ref := strings.TrimSpace(provider.BindPasswordRef); ref != "" {
		if _, err := iketconfig.ResolveSecretRef(ref); err != nil {
			status.addFail("LDAP bind password ref could not be resolved: %v", err)
		} else {
			status.addOK("LDAP bind password ref resolved successfully")
		}
	}

	checkIdentityProviderURLs(status, name, provider)
	checkIdentityProviderDiscovery(status, client, name, provider)
	checkIdentityProviderJWKS(status, client, name, provider)
	checkIdentityProviderIntrospection(status, client, name, provider)
	checkIdentityProviderLDAP(status, name, provider, timeout)
	ldapBindPrincipal := inspectIdentityProviderLDAPBind(status, name, provider, ldapBindUsername, ldapBindPasswordRef)

	selectedClaimMapName, principalSummary, err := buildIdentityProviderClaimMapPreview(cfg, name, claimMapOverride, sampleClaims)
	if err != nil {
		return identityProviderTestReport{}, err
	}
	if principalSummary == nil && ldapBindPrincipal != nil {
		principalSummary = ldapBindPrincipal
		status.addOK("LDAP bind principal selected for route and authorization preview")
	}
	if selectedClaimMapName != "" {
		status.addOK("claim map preview selected: %s", selectedClaimMapName)
	}
	if principalSummary != nil {
		status.addOK("sample claims normalized into Iket principal preview")
	} else if len(sampleClaims) > 0 {
		status.addWarn("sample claims were provided but no claim map could be resolved for preview")
	}

	selectedCompareClaimMapName, comparedPrincipalSummary, err := buildIdentityProviderClaimMapPreview(cfg, name, compareClaimMapOverride, compareSampleClaims)
	if err != nil {
		return identityProviderTestReport{}, err
	}
	if selectedCompareClaimMapName != "" {
		status.addOK("comparison claim map selected: %s", selectedCompareClaimMapName)
	}
	if comparedPrincipalSummary != nil {
		status.addOK("comparison sample claims normalized into Iket principal preview")
	} else if len(compareSampleClaims) > 0 {
		status.addWarn("comparison sample claims were provided but no claim map could be resolved for preview")
	}
	normalizationDiffs := []string{}
	selectedPolicy := strings.TrimSpace(authorizationPolicyName)
	var authorizationAllowed *bool
	var comparedAuthorizationAllowed *bool
	if selectedPolicy != "" {
		policy, ok := cfg.Authorization.Policies[selectedPolicy]
		if !ok {
			return identityProviderTestReport{}, fmt.Errorf("authorization policy %q not found", selectedPolicy)
		}
		if principalSummary != nil {
			value := gateway.AuthorizationPolicyMatchesIdentity(authcontext.IdentityContextFromPrincipal(principalFromSummary(*principalSummary)), policy)
			authorizationAllowed = &value
			status.addOK("authorization policy %q evaluated for primary normalized principal", selectedPolicy)
		}
		if comparedPrincipalSummary != nil {
			value := gateway.AuthorizationPolicyMatchesIdentity(authcontext.IdentityContextFromPrincipal(principalFromSummary(*comparedPrincipalSummary)), policy)
			comparedAuthorizationAllowed = &value
			status.addOK("authorization policy %q evaluated for comparison normalized principal", selectedPolicy)
		}
	}
	routeContract := inspectIdentityProviderRouteContract(cfg, status, identityProviderRouteContractOptions{
		ProviderName:                  name,
		RoutePath:                     routePath,
		RouteMethod:                   routeMethod,
		RouteHeaders:                  routeHeaders,
		RouteBucketKey:                routeBucketKey,
		CompareRoutePath:              compareRoutePath,
		CompareRouteMethod:            compareRouteMethod,
		CompareRouteHeaders:           compareRouteHeaders,
		CompareRouteBucketKey:         compareRouteBucketKey,
		Principal:                     principalSummary,
		ComparePrincipal:              comparedPrincipalSummary,
		BearerToken:                   sampleBearerToken,
		LiveTokenIntrospection:        sampleLiveTokenIntrospection,
		CompareBearerToken:            compareBearerToken,
		CompareLiveTokenIntrospection: compareLiveTokenIntrospection,
	})
	principalSummary = routeContract.Principal
	comparedPrincipalSummary = routeContract.ComparePrincipal
	normalizationDiffs = diffSimulationPrincipalSummaries(principalSummary, comparedPrincipalSummary)
	if len(normalizationDiffs) > 0 {
		status.addOK("normalization comparison produced %d changed field(s)", len(normalizationDiffs))
	}

	report := identityProviderTestReport{
		Name:                          name,
		Source:                        source,
		Type:                          strings.TrimSpace(provider.Type),
		Issuer:                        strings.TrimSpace(provider.Issuer),
		JWKSURI:                       strings.TrimSpace(provider.JWKSURI),
		IntrospectionURI:              strings.TrimSpace(provider.IntrospectionURI),
		URL:                           strings.TrimSpace(provider.URL),
		BaseDN:                        strings.TrimSpace(provider.BaseDN),
		UserFilter:                    strings.TrimSpace(provider.UserFilter),
		UserDNTemplate:                strings.TrimSpace(provider.UserDNTemplate),
		GroupBaseDN:                   strings.TrimSpace(provider.GroupBaseDN),
		GroupFilter:                   strings.TrimSpace(provider.GroupFilter),
		StartTLS:                      provider.StartTLS,
		LDAPUsername:                  strings.TrimSpace(ldapBindUsername),
		LDAPBindPrincipal:             ldapBindPrincipal,
		Strategies:                    strategies,
		ClaimMap:                      selectedClaimMapName,
		SampleClaimsFile:              strings.TrimSpace(sampleClaimsFile),
		NormalizedPrincipal:           principalSummary,
		CompareClaimMap:               selectedCompareClaimMapName,
		CompareSampleClaimsFile:       strings.TrimSpace(compareSampleClaimsFile),
		ComparedNormalizedPrincipal:   comparedPrincipalSummary,
		NormalizationDiffs:            normalizationDiffs,
		AuthorizationPolicy:           selectedPolicy,
		AuthorizationAllowed:          authorizationAllowed,
		ComparedAuthorizationAllowed:  comparedAuthorizationAllowed,
		RoutePath:                     routeContract.RoutePath,
		RouteMethod:                   routeContract.RouteMethod,
		RouteHeaders:                  routeContract.RouteHeaders,
		RouteBucketKey:                routeContract.RouteBucketKey,
		RouteMatched:                  routeContract.RouteMatched,
		RouteMatchReason:              routeContract.RouteMatchReason,
		CompareRoutePath:              routeContract.CompareRoutePath,
		CompareRouteMethod:            routeContract.CompareRouteMethod,
		CompareRouteHeaders:           routeContract.CompareRouteHeaders,
		CompareRouteBucketKey:         routeContract.CompareRouteBucketKey,
		ComparedRouteMatched:          routeContract.ComparedRouteMatched,
		ComparedRouteMatchReason:      routeContract.ComparedRouteMatchReason,
		RouteAccessOutcome:            routeContract.RouteAccessOutcome,
		RouteAccessReason:             routeContract.RouteAccessReason,
		RouteAccessAudit:              routeContract.RouteAccessAudit,
		ComparedRouteAccessOutcome:    routeContract.ComparedRouteAccessOutcome,
		ComparedRouteAccessReason:     routeContract.ComparedRouteAccessReason,
		ComparedRouteAccessAudit:      routeContract.ComparedRouteAccessAudit,
		ProjectedHeaders:              routeContract.ProjectedHeaders,
		ComparedProjectedHeaders:      routeContract.ComparedProjectedHeaders,
		RoutePolicyInspection:         routeContract.RoutePolicyInspection,
		ComparedRoutePolicyInspection: routeContract.ComparedRoutePolicyInspection,
		SelectedBackend:               routeContract.SelectedBackend,
		ComparedSelectedBackend:       routeContract.ComparedSelectedBackend,
		BackendCandidates:             routeContract.BackendCandidates,
		ComparedBackendCandidates:     routeContract.ComparedBackendCandidates,
		RouteContractDiffs:            routeContract.RouteContractDiffs,
		Timeout:                       timeout.String(),
		OK:                            status.ok,
		Warnings:                      status.warn,
		Failures:                      status.fail,
		Success:                       status.fail == 0,
		Checks:                        status.report("identity-provider-test").Checks,
	}
	return report, nil
}
