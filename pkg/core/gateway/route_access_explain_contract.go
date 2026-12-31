package gateway

import "strings"

const (
	RouteAccessOutcomeAllowed = "allowed"
	RouteAccessOutcomeDenied  = "denied"
	RouteAccessOutcomeError   = "error"

	RouteAccessReasonPublicRoute                         = "public_route"
	RouteAccessReasonAuthenticationRequiredByPlugin      = "authentication_required_by_plugin"
	RouteAccessReasonAuthPluginMismatch                  = "auth_plugin_mismatch"
	RouteAccessReasonAuthenticationRequired              = "authentication_required"
	RouteAccessReasonUnknownAuthStrategy                 = "unknown_auth_strategy"
	RouteAccessReasonAuthenticationRequiredByStrategy    = "authentication_required_by_strategy"
	RouteAccessReasonAuthStrategyMismatch                = "auth_strategy_mismatch"
	RouteAccessReasonRolesRequired                       = "roles_required"
	RouteAccessReasonServiceGroupRequired                = "service_group_required"
	RouteAccessReasonScopesRequired                      = "scopes_required"
	RouteAccessReasonUnknownAuthorizationPolicy          = "unknown_authorization_policy"
	RouteAccessReasonAuthorizationPolicyRequiresIdentity = "authorization_policy_requires_identity"
	RouteAccessReasonAuthorizationPolicyDenied           = "authorization_policy_denied"
	RouteAccessReasonSamplePrincipalSatisfiesRoute       = "sample_principal_satisfies_route"
	RouteAccessReasonSamplePrincipalSatisfiesSimulated   = "sample_principal_satisfies_simulated_checks"
)

// NormalizeRouteAccessExplanation applies public defaults to a route access contract.
func NormalizeRouteAccessExplanation(explanation RouteAccessExplanation) RouteAccessExplanation {
	explanation.Outcome = strings.TrimSpace(explanation.Outcome)
	explanation.Reason = strings.TrimSpace(explanation.Reason)
	if explanation.Outcome == "" {
		explanation.Outcome = RouteAccessOutcomeAllowed
	}
	if explanation.Reason == "" {
		explanation.Reason = RouteAccessReasonPublicRoute
	}
	explanation.Requirements = cloneRouteAccessStrings(explanation.Requirements)
	explanation.Notes = cloneRouteAccessStrings(explanation.Notes)
	explanation.Audit = normalizeRouteAccessDecisionAudit(explanation.Audit, explanation.Outcome, explanation.Reason)
	return explanation
}

func cloneRouteAccessStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return append([]string(nil), values...)
}
