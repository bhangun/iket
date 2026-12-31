package gateway

import (
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

const (
	routeAuthorizationPolicyMatchReasonMatched          = "matched"
	routeAuthorizationPolicyMatchReasonAllOfFailed      = "all_of_failed"
	routeAuthorizationPolicyMatchReasonAnyOfFailed      = "any_of_failed"
	routeAuthorizationPolicyMatchReasonNotMatched       = "not_matched"
	routeAuthorizationPolicyMatchReasonScopesAnyMissing = "scopes_any_missing"
	routeAuthorizationPolicyMatchReasonScopesAllMissing = "scopes_all_missing"
	routeAuthorizationPolicyMatchReasonRolesAnyMissing  = "roles_any_missing"
	routeAuthorizationPolicyMatchReasonRolesAllMissing  = "roles_all_missing"
	routeAuthorizationPolicyMatchReasonGroupsAnyMissing = "groups_any_missing"
	routeAuthorizationPolicyMatchReasonClientIDMissing  = "client_id_missing"
	routeAuthorizationPolicyMatchReasonTenantMissing    = "tenant_missing"
	routeAuthorizationPolicyMatchReasonClaimMismatch    = "claim_mismatch"
)

type routeAuthorizationPolicyMatchEvaluation struct {
	Matched bool
	Reason  string
}

func authorizationPolicyMatches(identity authcontext.IdentityContext, policy config.AuthorizationPolicyConfig) bool {
	return evaluateAuthorizationPolicyMatch(identity, policy).Matched
}

func evaluateAuthorizationPolicyMatch(identity authcontext.IdentityContext, policy config.AuthorizationPolicyConfig) routeAuthorizationPolicyMatchEvaluation {
	if len(policy.AllOf) > 0 && !authorizationPolicyAllOfMatches(identity, policy.AllOf) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonAllOfFailed)
	}
	if len(policy.AnyOf) > 0 && !authorizationPolicyAnyOfMatches(identity, policy.AnyOf) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonAnyOfFailed)
	}
	if policy.Not != nil && authorizationPolicyMatches(identity, config.AuthorizationPolicyConfig(*policy.Not)) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonNotMatched)
	}
	if len(policy.ScopesAny) > 0 && !intersectsFolded(identity.Scopes, policy.ScopesAny) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonScopesAnyMissing)
	}
	if len(policy.ScopesAll) > 0 && !containsAllFolded(identity.Scopes, policy.ScopesAll) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonScopesAllMissing)
	}
	if len(policy.RolesAny) > 0 && !intersectsFolded(identity.Roles, policy.RolesAny) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonRolesAnyMissing)
	}
	if len(policy.RolesAll) > 0 && !containsAllFolded(identity.Roles, policy.RolesAll) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonRolesAllMissing)
	}
	if len(policy.GroupsAny) > 0 && !intersectsFolded(identity.Groups, policy.GroupsAny) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonGroupsAnyMissing)
	}
	if len(policy.ClientIDs) > 0 && !containsFolded(policy.ClientIDs, identity.ClientID) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonClientIDMissing)
	}
	if len(policy.Tenants) > 0 && !containsFolded(policy.Tenants, identity.Tenant) {
		return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonTenantMissing)
	}
	for key, expected := range policy.ClaimsMatch {
		if !strings.EqualFold(strings.TrimSpace(identity.Attributes[key]), strings.TrimSpace(expected)) {
			return routeAuthorizationPolicyMatchFailed(routeAuthorizationPolicyMatchReasonClaimMismatch)
		}
	}
	return routeAuthorizationPolicyMatchPassed(routeAuthorizationPolicyMatchReasonMatched)
}

func authorizationPolicyAllOfMatches(identity authcontext.IdentityContext, conditions []config.AuthorizationCondition) bool {
	for _, condition := range conditions {
		if !authorizationPolicyMatches(identity, config.AuthorizationPolicyConfig(condition)) {
			return false
		}
	}
	return true
}

func authorizationPolicyAnyOfMatches(identity authcontext.IdentityContext, conditions []config.AuthorizationCondition) bool {
	for _, condition := range conditions {
		if authorizationPolicyMatches(identity, config.AuthorizationPolicyConfig(condition)) {
			return true
		}
	}
	return false
}

func routeAuthorizationPolicyMatchPassed(reason string) routeAuthorizationPolicyMatchEvaluation {
	return routeAuthorizationPolicyMatchEvaluation{Matched: true, Reason: reason}
}

func routeAuthorizationPolicyMatchFailed(reason string) routeAuthorizationPolicyMatchEvaluation {
	return routeAuthorizationPolicyMatchEvaluation{Reason: reason}
}
