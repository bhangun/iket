package gateway

import (
	"reflect"
	"testing"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func TestRouteAccessExplanationContractConstantsPreservePublicValues(t *testing.T) {
	tests := map[string]string{
		"allowed":                                     RouteAccessOutcomeAllowed,
		"denied":                                      RouteAccessOutcomeDenied,
		"error":                                       RouteAccessOutcomeError,
		"public_route":                                RouteAccessReasonPublicRoute,
		"authentication_required_by_plugin":           RouteAccessReasonAuthenticationRequiredByPlugin,
		"auth_plugin_mismatch":                        RouteAccessReasonAuthPluginMismatch,
		"authentication_required":                     RouteAccessReasonAuthenticationRequired,
		"unknown_auth_strategy":                       RouteAccessReasonUnknownAuthStrategy,
		"authentication_required_by_strategy":         RouteAccessReasonAuthenticationRequiredByStrategy,
		"auth_strategy_mismatch":                      RouteAccessReasonAuthStrategyMismatch,
		"roles_required":                              RouteAccessReasonRolesRequired,
		"service_group_required":                      RouteAccessReasonServiceGroupRequired,
		"scopes_required":                             RouteAccessReasonScopesRequired,
		"unknown_authorization_policy":                RouteAccessReasonUnknownAuthorizationPolicy,
		"authorization_policy_requires_identity":      RouteAccessReasonAuthorizationPolicyRequiresIdentity,
		"authorization_policy_denied":                 RouteAccessReasonAuthorizationPolicyDenied,
		"sample_principal_satisfies_route":            RouteAccessReasonSamplePrincipalSatisfiesRoute,
		"sample_principal_satisfies_simulated_checks": RouteAccessReasonSamplePrincipalSatisfiesSimulated,
	}

	for want, got := range tests {
		if got != want {
			t.Fatalf("expected contract value %q, got %q", want, got)
		}
	}
}

func TestNormalizeRouteAccessExplanationDefaultsAndCopiesContractFields(t *testing.T) {
	requirements := []string{"authenticated request"}
	notes := []string{"custom plugin simulated"}
	auditRequirements := []string{"authorization policy admins_only"}
	auditNotes := []string{"authorization_policy denial reason: roles_any_missing"}
	auditMethods := []string{"GET"}
	auditRoles := []string{"admin"}
	explanation := NormalizeRouteAccessExplanation(RouteAccessExplanation{
		Outcome:      " ",
		Reason:       "\t",
		StrategyName: "user_jwt",
		Requirements: requirements,
		Notes:        notes,
		Audit: &RouteAccessDecisionAudit{
			Route: &RouteAccessDecisionRouteAudit{
				Path:    "/orders",
				Methods: auditMethods,
			},
			Principal: &RouteAccessDecisionPrincipalAudit{
				Subject: "user-123",
				Roles:   auditRoles,
			},
			Requirements: auditRequirements,
			Notes:        auditNotes,
		},
	})

	if explanation.Outcome != RouteAccessOutcomeAllowed || explanation.Reason != RouteAccessReasonPublicRoute {
		t.Fatalf("expected default allowed public route contract, got %+v", explanation)
	}
	if explanation.Audit == nil || explanation.Audit.Outcome != RouteAccessOutcomeAllowed || explanation.Audit.Reason != RouteAccessReasonPublicRoute {
		t.Fatalf("expected audit defaults to follow normalized top-level fields, got %+v", explanation.Audit)
	}
	if explanation.StrategyName != "user_jwt" {
		t.Fatalf("expected metadata to be preserved, got %+v", explanation)
	}
	requirements[0] = "mutated"
	notes[0] = "mutated"
	auditRequirements[0] = "mutated"
	auditNotes[0] = "mutated"
	auditMethods[0] = "POST"
	auditRoles[0] = "viewer"
	if !reflect.DeepEqual(explanation.Requirements, []string{"authenticated request"}) {
		t.Fatalf("expected requirements to be copied, got %+v", explanation.Requirements)
	}
	if !reflect.DeepEqual(explanation.Notes, []string{"custom plugin simulated"}) {
		t.Fatalf("expected notes to be copied, got %+v", explanation.Notes)
	}
	if !reflect.DeepEqual(explanation.Audit.Requirements, []string{"authorization policy admins_only"}) {
		t.Fatalf("expected audit requirements to be copied, got %+v", explanation.Audit.Requirements)
	}
	if !reflect.DeepEqual(explanation.Audit.Notes, []string{"authorization_policy denial reason: roles_any_missing"}) {
		t.Fatalf("expected audit notes to be copied, got %+v", explanation.Audit.Notes)
	}
	if !reflect.DeepEqual(explanation.Audit.Route.Methods, []string{"GET"}) {
		t.Fatalf("expected audit route methods to be copied, got %+v", explanation.Audit.Route.Methods)
	}
	if !reflect.DeepEqual(explanation.Audit.Principal.Roles, []string{"admin"}) {
		t.Fatalf("expected audit principal roles to be copied, got %+v", explanation.Audit.Principal.Roles)
	}
}

func TestExplainRouteAccessHandlesNilConfigForRouteOnlyRules(t *testing.T) {
	explanation := ExplainRouteAccess(nil, config.RouterConfig{RequireAuth: true})

	if explanation.Outcome != RouteAccessOutcomeDenied || explanation.Reason != RouteAccessReasonAuthenticationRequired {
		t.Fatalf("expected nil config route-only auth denial, got %+v", explanation)
	}
	if !reflect.DeepEqual(explanation.Requirements, []string{"authenticated request"}) {
		t.Fatalf("expected route-only requirement to be preserved, got %+v", explanation.Requirements)
	}
}

func TestExplainRouteAccessHandlesNilConfigForNamedReferences(t *testing.T) {
	strategy := ExplainRouteAccess(nil, config.RouterConfig{AuthStrategy: "user_jwt"})
	if strategy.Outcome != RouteAccessOutcomeError || strategy.Reason != RouteAccessReasonUnknownAuthStrategy {
		t.Fatalf("expected unknown strategy error for nil config, got %+v", strategy)
	}
	if strategy.StrategyName != "user_jwt" {
		t.Fatalf("expected strategy name to be retained, got %+v", strategy)
	}

	policy := ExplainRouteAccess(nil, config.RouterConfig{AuthorizationPolicy: "admins_only"})
	if policy.Outcome != RouteAccessOutcomeError || policy.Reason != RouteAccessReasonUnknownAuthorizationPolicy {
		t.Fatalf("expected unknown policy error for nil config, got %+v", policy)
	}
	if policy.AuthorizationPolicy != "admins_only" {
		t.Fatalf("expected policy name to be retained, got %+v", policy)
	}
}

func TestExplainRouteAccessUnknownStrategyRetainsPriorSimulationContext(t *testing.T) {
	cfg := &config.Config{}
	route := config.RouterConfig{
		AuthPlugin:   "custom-enterprise-plugin",
		AuthStrategy: "missing_strategy",
	}
	principal := authcontext.Principal{Source: principalSourceJWT}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != RouteAccessOutcomeError || explanation.Reason != RouteAccessReasonUnknownAuthStrategy {
		t.Fatalf("expected unknown strategy error, got %+v", explanation)
	}
	if explanation.StrategyName != "missing_strategy" {
		t.Fatalf("expected strategy name to be retained, got %+v", explanation)
	}
	if !reflect.DeepEqual(explanation.Requirements, []string{
		"authenticated principal satisfying auth_plugin custom-enterprise-plugin",
	}) {
		t.Fatalf("expected prior requirements to be retained, got %+v", explanation.Requirements)
	}
	if len(explanation.Notes) != 1 {
		t.Fatalf("expected prior simulation note to be retained, got %+v", explanation.Notes)
	}
}

func TestExplainRouteAccessUsesAuthPluginCatalog(t *testing.T) {
	cfg := &config.Config{}
	route := config.RouterConfig{AuthPlugin: "basic_auth"}

	allowed := ExplainRouteAccessWithPrincipal(cfg, route, &authcontext.Principal{Source: principalSourceAdminBasicAuth})
	if allowed.Outcome != "allowed" || allowed.Reason != "sample_principal_satisfies_route" {
		t.Fatalf("expected basic auth principal to satisfy route, got %+v", allowed)
	}

	denied := ExplainRouteAccessWithPrincipal(cfg, route, &authcontext.Principal{Source: principalSourceJWT})
	if denied.Outcome != "denied" || denied.Reason != "auth_plugin_mismatch" {
		t.Fatalf("expected jwt principal to be rejected for basic_auth route, got %+v", denied)
	}
}

func TestExplainRouteAccessTreatsUnknownAuthPluginAsAuthenticatedOnly(t *testing.T) {
	cfg := &config.Config{}
	route := config.RouterConfig{AuthPlugin: "custom-enterprise-plugin"}
	principal := authcontext.Principal{Source: principalSourceJWT}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != "allowed" || explanation.Reason != "sample_principal_satisfies_simulated_checks" {
		t.Fatalf("expected custom plugin to be treated as authenticated-only simulation, got %+v", explanation)
	}
	if len(explanation.Notes) != 1 {
		t.Fatalf("expected custom plugin simulation note, got %+v", explanation.Notes)
	}
}

func TestExplainRouteAccessUsesStructuredAuthStrategyEvaluator(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"user_oauth2": {Type: config.AuthStrategyTypeOAuth2Introspection},
			},
		},
	}
	route := config.RouterConfig{AuthStrategy: "user_oauth2"}
	principal := authcontext.Principal{Source: principalSourceJWT}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != "denied" || explanation.Reason != "auth_strategy_mismatch" {
		t.Fatalf("expected auth strategy mismatch, got %+v", explanation)
	}
	if explanation.StrategyName != "user_oauth2" || explanation.StrategyType != config.AuthStrategyTypeOAuth2Introspection {
		t.Fatalf("expected strategy details to be preserved, got %+v", explanation)
	}
	if !reflect.DeepEqual(explanation.Notes, []string{"auth_strategy mismatch reason: " + routeAuthStrategyMatchReasonPrincipalSourceMismatch}) {
		t.Fatalf("expected structured strategy mismatch note, got %+v", explanation.Notes)
	}
}

func TestExplainRouteAccessUsesStrategyRuntimeForAnonymousStrategy(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"anonymous": {Type: config.AuthStrategyTypeAnonymous},
			},
		},
	}
	route := config.RouterConfig{AuthStrategy: "anonymous"}

	explanation := ExplainRouteAccess(cfg, route)
	if explanation.Outcome != RouteAccessOutcomeAllowed || explanation.Reason != RouteAccessReasonPublicRoute {
		t.Fatalf("expected anonymous strategy to keep route public, got %+v", explanation)
	}
	if explanation.StrategyName != "anonymous" || explanation.StrategyType != config.AuthStrategyTypeAnonymous {
		t.Fatalf("expected anonymous strategy metadata to be preserved, got %+v", explanation)
	}
	if len(explanation.Requirements) != 0 {
		t.Fatalf("expected anonymous strategy to add no requirements, got %+v", explanation.Requirements)
	}
}

func TestExplainRouteAccessPolicyDenialRetainsSimulationNotes(t *testing.T) {
	cfg := &config.Config{
		Authorization: config.AuthorizationConfig{
			Policies: map[string]config.AuthorizationPolicyConfig{
				"admins_only": {RolesAny: []string{"admin"}},
			},
		},
	}
	route := config.RouterConfig{AuthPlugin: "custom-enterprise-plugin", AuthorizationPolicy: "admins_only"}
	principal := authcontext.Principal{Source: principalSourceJWT, Roles: []string{"viewer"}}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != "denied" || explanation.Reason != "authorization_policy_denied" {
		t.Fatalf("expected authorization policy denial, got %+v", explanation)
	}
	if !reflect.DeepEqual(explanation.Requirements, []string{
		"authenticated principal satisfying auth_plugin custom-enterprise-plugin",
		"authorization policy admins_only",
	}) {
		t.Fatalf("unexpected requirements: %+v", explanation.Requirements)
	}
	if !reflect.DeepEqual(explanation.Notes, []string{
		"auth_plugin custom-enterprise-plugin is not fully simulated; provided principal is treated as authenticated only",
		"authorization_policy denial reason: " + routeAuthorizationPolicyMatchReasonRolesAnyMissing,
	}) {
		t.Fatalf("expected policy denial to retain simulation and policy notes, got %+v", explanation.Notes)
	}
}

func TestExplainRouteAccessBuildsDecisionAudit(t *testing.T) {
	cfg := &config.Config{
		Auth: config.AuthConfig{
			Strategies: map[string]config.AuthStrategyConfig{
				"user_jwt": {
					Type:             config.AuthStrategyTypeOIDCJWT,
					Provider:         "main",
					AllowedAudiences: []string{"gateway"},
				},
			},
		},
		Identity: config.IdentityConfig{
			Providers: map[string]config.IdentityProviderConfig{
				"main": {
					Type:   "oidc",
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
		},
		Authorization: config.AuthorizationConfig{
			Policies: map[string]config.AuthorizationPolicyConfig{
				"orders_read": {
					RolesAny:  []string{"orders.viewer"},
					GroupsAny: []string{"ops"},
					ScopesAny: []string{"orders.read"},
					Tenants:   []string{"acme"},
				},
			},
		},
		Services: []config.ServiceConfig{{
			Version: 1,
			Services: []config.Service{{
				Name:   "orders",
				Host:   "http://orders:8080",
				Group:  "ops",
				Scopes: []string{"orders.read"},
				Routes: []config.RouterConfig{{
					Name:                "list-orders",
					Path:                "/orders",
					Methods:             []string{"GET"},
					RequireAuth:         true,
					AuthPlugin:          "jwt",
					AuthStrategy:        "user_jwt",
					AuthorizationPolicy: "orders_read",
					Roles:               []string{"orders.viewer"},
					Scopes:              []string{"orders.read"},
				}},
			}},
		}},
	}
	route := cfg.GetAllRoutesFromServices(nil)[0]
	principal := authcontext.Principal{
		Source:   principalSourceJWT,
		Subject:  "user-123",
		UserID:   "user-123",
		Username: "reader",
		Issuer:   "https://iam.example.com/realms/prod",
		ClientID: "client-a",
		Audience: []string{"gateway"},
		Roles:    []string{"orders.viewer"},
		Groups:   []string{"ops"},
		Scopes:   []string{"orders.read"},
		Custom: map[string]string{
			"tenant": "acme",
		},
	}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != RouteAccessOutcomeAllowed || explanation.Reason != RouteAccessReasonSamplePrincipalSatisfiesRoute {
		t.Fatalf("expected route access to be allowed, got %+v", explanation)
	}
	if explanation.Audit == nil {
		t.Fatalf("expected decision audit to be present")
	}
	if explanation.Audit.Outcome != explanation.Outcome || explanation.Audit.Reason != explanation.Reason || !explanation.Audit.Authenticated {
		t.Fatalf("expected audit outcome/reason/authentication to mirror decision, got %+v", explanation.Audit)
	}
	if explanation.Audit.Route == nil || explanation.Audit.Route.Path != "/orders" || explanation.Audit.Route.Name != "list-orders" || explanation.Audit.Route.ServiceName != "orders" || explanation.Audit.Route.ServiceHost != "http://orders:8080" || explanation.Audit.Route.ServiceGroup != "ops" {
		t.Fatalf("expected route audit metadata, got %+v", explanation.Audit.Route)
	}
	if !reflect.DeepEqual(explanation.Audit.Route.Methods, []string{"GET"}) {
		t.Fatalf("expected route audit methods, got %+v", explanation.Audit.Route.Methods)
	}
	if explanation.Audit.Controls == nil || explanation.Audit.Controls.AuthPlugin != "jwt" || explanation.Audit.Controls.StrategyName != "user_jwt" || explanation.Audit.Controls.StrategyType != config.AuthStrategyTypeOIDCJWT || explanation.Audit.Controls.AuthorizationPolicy != "orders_read" {
		t.Fatalf("expected controls audit metadata, got %+v", explanation.Audit.Controls)
	}
	if explanation.Audit.Principal == nil || explanation.Audit.Principal.Source != principalSourceJWT || explanation.Audit.Principal.Subject != "user-123" || explanation.Audit.Principal.Username != "reader" || explanation.Audit.Principal.ClientID != "client-a" || explanation.Audit.Principal.Issuer != "https://iam.example.com/realms/prod" || explanation.Audit.Principal.Tenant != "acme" {
		t.Fatalf("expected principal audit metadata, got %+v", explanation.Audit.Principal)
	}
	if !reflect.DeepEqual(explanation.Audit.Principal.Roles, []string{"orders.viewer"}) || !reflect.DeepEqual(explanation.Audit.Principal.Groups, []string{"ops"}) || !reflect.DeepEqual(explanation.Audit.Principal.Scopes, []string{"orders.read"}) {
		t.Fatalf("expected principal authorization attributes, got %+v", explanation.Audit.Principal)
	}
	if !reflect.DeepEqual(explanation.Audit.Requirements, explanation.Requirements) {
		t.Fatalf("expected audit requirements to match top-level requirements, got %+v", explanation.Audit.Requirements)
	}
}

func TestExplainRouteAccessEarlyRouteDenialPreservesLegacyNoteBehavior(t *testing.T) {
	cfg := &config.Config{}
	route := config.RouterConfig{
		AuthPlugin:  "custom-enterprise-plugin",
		RequireAuth: true,
		Roles:       []string{"admin"},
	}
	principal := authcontext.Principal{Source: principalSourceJWT, Roles: []string{"viewer"}}

	explanation := ExplainRouteAccessWithPrincipal(cfg, route, &principal)
	if explanation.Outcome != "denied" || explanation.Reason != "roles_required" {
		t.Fatalf("expected role denial, got %+v", explanation)
	}
	if len(explanation.Notes) != 0 {
		t.Fatalf("expected early route denial to omit simulation notes for compatibility, got %+v", explanation.Notes)
	}
	if explanation.Audit == nil || !reflect.DeepEqual(explanation.Audit.Notes, []string{
		"auth_plugin custom-enterprise-plugin is not fully simulated; provided principal is treated as authenticated only",
	}) {
		t.Fatalf("expected audit to retain internal simulation notes, got %+v", explanation.Audit)
	}
}
