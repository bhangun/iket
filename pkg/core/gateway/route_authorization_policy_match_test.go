package gateway

import (
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestEvaluateAuthorizationPolicyMatchReportsReasons(t *testing.T) {
	identity := authcontext.IdentityContext{
		ClientID:   "client-a",
		Tenant:     "acme",
		Scopes:     []string{"orders.read", "orders.write"},
		Roles:      []string{"viewer", "operator"},
		Groups:     []string{"ops"},
		Attributes: map[string]string{"tier": "gold"},
	}

	tests := []struct {
		name       string
		policy     config.AuthorizationPolicyConfig
		wantMatch  bool
		wantReason string
	}{
		{
			name:       "empty policy matches",
			wantMatch:  true,
			wantReason: routeAuthorizationPolicyMatchReasonMatched,
		},
		{
			name: "all_of failed",
			policy: config.AuthorizationPolicyConfig{
				AllOf: []config.AuthorizationCondition{{ScopesAll: []string{"orders.admin"}}},
			},
			wantReason: routeAuthorizationPolicyMatchReasonAllOfFailed,
		},
		{
			name: "any_of failed",
			policy: config.AuthorizationPolicyConfig{
				AnyOf: []config.AuthorizationCondition{
					{RolesAny: []string{"admin"}},
					{GroupsAny: []string{"finance"}},
				},
			},
			wantReason: routeAuthorizationPolicyMatchReasonAnyOfFailed,
		},
		{
			name: "not matched",
			policy: config.AuthorizationPolicyConfig{
				Not: authorizationConditionPtr(config.AuthorizationCondition{RolesAny: []string{"viewer"}}),
			},
			wantReason: routeAuthorizationPolicyMatchReasonNotMatched,
		},
		{
			name:       "scopes any missing",
			policy:     config.AuthorizationPolicyConfig{ScopesAny: []string{"orders.admin"}},
			wantReason: routeAuthorizationPolicyMatchReasonScopesAnyMissing,
		},
		{
			name:       "scopes all missing",
			policy:     config.AuthorizationPolicyConfig{ScopesAll: []string{"orders.read", "orders.admin"}},
			wantReason: routeAuthorizationPolicyMatchReasonScopesAllMissing,
		},
		{
			name:       "roles any missing",
			policy:     config.AuthorizationPolicyConfig{RolesAny: []string{"admin"}},
			wantReason: routeAuthorizationPolicyMatchReasonRolesAnyMissing,
		},
		{
			name:       "roles all missing",
			policy:     config.AuthorizationPolicyConfig{RolesAll: []string{"viewer", "admin"}},
			wantReason: routeAuthorizationPolicyMatchReasonRolesAllMissing,
		},
		{
			name:       "groups any missing",
			policy:     config.AuthorizationPolicyConfig{GroupsAny: []string{"finance"}},
			wantReason: routeAuthorizationPolicyMatchReasonGroupsAnyMissing,
		},
		{
			name:       "client id missing",
			policy:     config.AuthorizationPolicyConfig{ClientIDs: []string{"client-b"}},
			wantReason: routeAuthorizationPolicyMatchReasonClientIDMissing,
		},
		{
			name:       "tenant missing",
			policy:     config.AuthorizationPolicyConfig{Tenants: []string{"globex"}},
			wantReason: routeAuthorizationPolicyMatchReasonTenantMissing,
		},
		{
			name:       "claim mismatch",
			policy:     config.AuthorizationPolicyConfig{ClaimsMatch: map[string]string{"tier": "platinum"}},
			wantReason: routeAuthorizationPolicyMatchReasonClaimMismatch,
		},
		{
			name: "matched",
			policy: config.AuthorizationPolicyConfig{
				ScopesAll:   []string{"orders.read", "orders.write"},
				RolesAny:    []string{"viewer"},
				GroupsAny:   []string{"ops"},
				ClientIDs:   []string{"client-a"},
				Tenants:     []string{"acme"},
				ClaimsMatch: map[string]string{"tier": "gold"},
			},
			wantMatch:  true,
			wantReason: routeAuthorizationPolicyMatchReasonMatched,
		},
	}

	for _, tt := range tests {
		evaluation := evaluateAuthorizationPolicyMatch(identity, tt.policy)
		if evaluation.Matched != tt.wantMatch || evaluation.Reason != tt.wantReason {
			t.Fatalf("%s: expected matched=%v reason=%q, got %+v", tt.name, tt.wantMatch, tt.wantReason, evaluation)
		}
		if got := AuthorizationPolicyMatchesIdentity(identity, tt.policy); got != tt.wantMatch {
			t.Fatalf("%s: expected exported wrapper match=%v, got %v", tt.name, tt.wantMatch, got)
		}
	}
}

func authorizationConditionPtr(condition config.AuthorizationCondition) *config.AuthorizationCondition {
	return &condition
}
