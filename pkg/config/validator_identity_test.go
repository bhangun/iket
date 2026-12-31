package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestIdentityProviderTypeCatalogEntriesAreUnique(t *testing.T) {
	assertUniqueNonEmptyValues(t, "identity provider type", KnownIdentityProviderTypes())
	for _, providerType := range KnownIdentityProviderTypes() {
		if _, ok := identityProviderTypeDefinitionFor(providerType); !ok {
			t.Fatalf("expected identity provider type %q to resolve from catalog", providerType)
		}
	}
}

func TestIdentityProviderTypeCatalogDeclaresValidators(t *testing.T) {
	tests := []struct {
		providerType string
		hasValidator bool
	}{
		{providerType: IdentityProviderTypeOIDC, hasValidator: true},
		{providerType: IdentityProviderTypeOAuth2, hasValidator: true},
		{providerType: IdentityProviderTypeMTLS},
		{providerType: IdentityProviderTypeAPIKey},
		{providerType: IdentityProviderTypeLDAP, hasValidator: true},
	}

	for _, tt := range tests {
		definition, ok := identityProviderTypeDefinitionFor(tt.providerType)
		if !ok {
			t.Fatalf("expected identity provider type %q to resolve from catalog", tt.providerType)
		}
		if got := definition.Validator != nil; got != tt.hasValidator {
			t.Fatalf("expected provider type %q validator=%v, got %v", tt.providerType, tt.hasValidator, got)
		}
	}
}

func TestAuthStrategyTypeCatalogEntriesAreUnique(t *testing.T) {
	assertUniqueNonEmptyValues(t, "auth strategy type", KnownAuthStrategyTypes())
	for _, strategyType := range KnownAuthStrategyTypes() {
		if _, ok := authStrategyTypeDefinitionFor(strategyType); !ok {
			t.Fatalf("expected auth strategy type %q to resolve from catalog", strategyType)
		}
	}
}

func TestAuthStrategyTypeCatalogDeclaresProviderRequirements(t *testing.T) {
	anonymous, ok := authStrategyTypeDefinitionFor(AuthStrategyTypeAnonymous)
	if !ok || anonymous.Provider.Required {
		t.Fatalf("expected anonymous strategy to be known and not require provider, got %+v", anonymous)
	}

	oidc, ok := authStrategyTypeDefinitionFor(AuthStrategyTypeOIDCJWT)
	if !ok || !oidc.Provider.Required || !oidc.Provider.allowsProviderType(IdentityProviderTypeAPIKey) {
		t.Fatalf("expected oidc_jwt strategy to require any provider, got %+v", oidc)
	}

	ldap, ok := authStrategyTypeDefinitionFor(AuthStrategyTypeLDAPBind)
	if !ok || !ldap.Provider.Required {
		t.Fatalf("expected ldap_bind strategy to require provider, got %+v", ldap)
	}
	if !ldap.Provider.allowsProviderType(IdentityProviderTypeLDAP) {
		t.Fatalf("expected ldap_bind strategy to allow ldap provider")
	}
	if ldap.Provider.allowsProviderType(IdentityProviderTypeOIDC) {
		t.Fatalf("expected ldap_bind strategy to reject oidc provider")
	}
}

func assertUniqueNonEmptyValues(t *testing.T, label string, values []string) {
	t.Helper()
	if len(values) == 0 {
		t.Fatalf("expected at least one %s", label)
	}
	seen := map[string]struct{}{}
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			t.Fatalf("expected %s catalog to avoid empty values", label)
		}
		if _, ok := seen[value]; ok {
			t.Fatalf("expected %s catalog to avoid duplicate value %q", label, value)
		}
		seen[value] = struct{}{}
	}
}

func TestIdentityConfigRuleRejectsUnknownProviderType(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {Type: "banana"},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "identity.providers.main.type") {
		t.Fatalf("expected identity provider type validation error, got %v", err)
	}
}

func TestIdentityConfigRuleReportsProvidersInNameOrder(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"zeta":  {Type: "banana"},
				"alpha": {Type: "banana"},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "identity.providers.alpha.type") {
		t.Fatalf("expected first provider validation error to target alpha, got %v", err)
	}
}

func TestIdentityConfigRuleReportsClaimMapsInNameOrder(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			ClaimMaps: map[string]IdentityClaimMap{
				"zeta":  {},
				"alpha": {},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "identity.claim_maps.alpha.subject") {
		t.Fatalf("expected first claim map validation error to target alpha, got %v", err)
	}
}

func TestIdentityConfigRuleReportsAuthStrategiesInNameOrder(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"zeta":  {Type: "banana"},
				"alpha": {Type: "banana"},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "auth.strategies.alpha.type") {
		t.Fatalf("expected first auth strategy validation error to target alpha, got %v", err)
	}
}

func TestIdentityConfigRuleReportsAuthorizationPoliciesInNameOrder(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Authorization: AuthorizationConfig{
			Policies: map[string]AuthorizationPolicyConfig{
				"zeta":  {ScopesAny: []string{""}},
				"alpha": {ScopesAny: []string{""}},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "authorization.policies.alpha.scopes_any") {
		t.Fatalf("expected first authorization policy validation error to target alpha, got %v", err)
	}
}

func TestIdentityConfigRuleReportsProviderURLFieldsInOrder(t *testing.T) {
	err := validateIdentityProviderConfig("identity.providers.main", IdentityProviderConfig{
		Type:             IdentityProviderTypeOAuth2,
		Issuer:           "://invalid-issuer",
		IntrospectionURI: "://invalid-introspection",
		URL:              "://invalid-url",
	})

	if err == nil || !strings.Contains(err.Error(), "identity.providers.main.issuer") {
		t.Fatalf("expected first URL validation error to target issuer, got %v", err)
	}
}

func TestIdentityConfigRuleReportsClaimPathFieldsInOrder(t *testing.T) {
	err := validateIdentityClaimMap("identity.claim_maps.default", IdentityClaimMap{
		Subject: "sub",
		Tenant:  []string{""},
		Scopes:  []string{""},
	})

	if err == nil || !strings.Contains(err.Error(), "identity.claim_maps.default.tenant") {
		t.Fatalf("expected first claim path validation error to target tenant, got %v", err)
	}
}

func TestIdentityConfigRuleReportsAuthorizationConditionFieldsInOrder(t *testing.T) {
	err := validateAuthorizationPolicyConfig("authorization.policies.orders", AuthorizationPolicyConfig{
		ScopesAny: []string{""},
		RolesAny:  []string{""},
	})

	if err == nil || !strings.Contains(err.Error(), "authorization.policies.orders.scopes_any") {
		t.Fatalf("expected first authorization condition validation error to target scopes_any, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsStrategyReferencingUnknownProvider(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"user_jwt": {
					Type:     AuthStrategyTypeOIDCJWT,
					Provider: "missing",
				},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "auth.strategies.user_jwt.provider") {
		t.Fatalf("expected strategy provider validation error, got %v", err)
	}
}

func TestIdentityReferenceResolversTrimNames(t *testing.T) {
	cfg := &Config{
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {Type: IdentityProviderTypeOIDC},
			},
			ClaimMaps: map[string]IdentityClaimMap{
				"default": {Subject: "sub"},
			},
		},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"user_jwt": {Type: AuthStrategyTypeOIDCJWT},
			},
		},
		Authorization: AuthorizationConfig{
			Policies: map[string]AuthorizationPolicyConfig{
				"orders_read": {ScopesAny: []string{"orders.read"}},
			},
		},
	}

	if _, name, err := resolveIdentityProviderReference(cfg, "field", " main "); err != nil || name != "main" {
		t.Fatalf("expected trimmed identity provider reference, got name=%q err=%v", name, err)
	}
	if _, name, err := resolveIdentityClaimMapReference(cfg, "field", " default "); err != nil || name != "default" {
		t.Fatalf("expected trimmed claim map reference, got name=%q err=%v", name, err)
	}
	if _, name, err := resolveAuthStrategyReference(cfg, "field", " user_jwt "); err != nil || name != "user_jwt" {
		t.Fatalf("expected trimmed auth strategy reference, got name=%q err=%v", name, err)
	}
	if _, name, err := resolveAuthorizationPolicyReference(cfg, "field", " orders_read "); err != nil || name != "orders_read" {
		t.Fatalf("expected trimmed authorization policy reference, got name=%q err=%v", name, err)
	}
}

func TestIdentityConfigRuleAllowsTrimmedStrategyReferences(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {
					Type:   IdentityProviderTypeOIDC,
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
			ClaimMaps: map[string]IdentityClaimMap{
				"default": {Subject: "sub"},
			},
		},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"user_jwt": {
					Type:     AuthStrategyTypeOIDCJWT,
					Provider: " main ",
					ClaimMap: " default ",
				},
			},
		},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected trimmed strategy references to validate, got %v", err)
	}
}

func TestIdentityConfigRuleAllowsFederatedReferencesFromRoutes(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {
					Type:   IdentityProviderTypeOIDC,
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
			ClaimMaps: map[string]IdentityClaimMap{
				"default": {
					Subject: "sub",
					Scopes:  []string{"scope"},
				},
			},
		},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"user_jwt": {
					Type:     AuthStrategyTypeOIDCJWT,
					Provider: "main",
					ClaimMap: "default",
				},
			},
		},
		Authorization: AuthorizationConfig{
			Policies: map[string]AuthorizationPolicyConfig{
				"orders_read": {
					ScopesAny: []string{"orders.read"},
				},
			},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []RouterConfig{{
					Path:                "/orders",
					Method:              "GET",
					RequireAuth:         true,
					AuthStrategy:        "user_jwt",
					AuthorizationPolicy: "orders_read",
					Backends: []Backend{{
						URLPattern: "/orders",
					}},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected federated references to validate, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsUnknownRouteAuthorizationPolicy(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []RouterConfig{{
					Path:                "/orders",
					Method:              "GET",
					RequireAuth:         true,
					AuthorizationPolicy: "missing",
					Backends: []Backend{{
						URLPattern: "/orders",
					}},
				}},
			}},
		}},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "authorization_policy") {
		t.Fatalf("expected route authorization policy validation error, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsInvalidProviderClientSecretRef(t *testing.T) {
	tmpDir := t.TempDir()
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {
					Type:             IdentityProviderTypeOAuth2,
					Issuer:           "https://iam.example.com/realms/prod",
					IntrospectionURI: "https://iam.example.com/realms/prod/introspect",
					ClientSecretRef:  "file:" + filepath.Join(tmpDir, "missing.secret"),
				},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "client_secret_ref") {
		t.Fatalf("expected client_secret_ref validation error, got %v", err)
	}
}

func TestIdentityConfigRuleAllowsEnvBackedProviderClientSecretRef(t *testing.T) {
	t.Setenv("IKET_TEST_PROVIDER_SECRET", "from-env")
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {
					Type:             IdentityProviderTypeOAuth2,
					Issuer:           "https://iam.example.com/realms/prod",
					IntrospectionURI: "https://iam.example.com/realms/prod/introspect",
					ClientSecretRef:  "env:IKET_TEST_PROVIDER_SECRET",
				},
			},
		},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected env-backed client_secret_ref to validate, got %v", err)
	}
}

func TestIdentityConfigRuleAllowsLDAPProviderAndStrategy(t *testing.T) {
	t.Setenv("IKET_TEST_LDAP_BIND_PASSWORD", "from-env")
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"directory": {
					Type:            IdentityProviderTypeLDAP,
					URL:             "ldaps://ldap.example.com:636",
					BaseDN:          "dc=example,dc=com",
					BindDN:          "cn=iket-reader,ou=svc,dc=example,dc=com",
					BindPasswordRef: "env:IKET_TEST_LDAP_BIND_PASSWORD",
					UserFilter:      "(uid={{username}})",
					GroupBaseDN:     "ou=groups,dc=example,dc=com",
					GroupFilter:     "(member={{dn}})",
				},
			},
		},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"ldap_users": {
					Type:     AuthStrategyTypeLDAPBind,
					Provider: "directory",
				},
			},
		},
		Services: []ServiceConfig{{
			Version: 1,
			Services: []Service{{
				Name: "orders",
				Host: "http://orders:8080",
				Routes: []RouterConfig{{
					Path:         "/orders",
					Method:       "GET",
					AuthStrategy: "ldap_users",
					Backends: []Backend{{
						URLPattern: "/orders",
					}},
				}},
			}},
		}},
	}

	if err := NewConfigValidator().Validate(cfg); err != nil {
		t.Fatalf("expected ldap provider and strategy to validate, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsInvalidLDAPURLScheme(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"directory": {
					Type:       IdentityProviderTypeLDAP,
					URL:        "https://ldap.example.com",
					BaseDN:     "dc=example,dc=com",
					UserFilter: "(uid={{username}})",
				},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "identity.providers.directory.url") {
		t.Fatalf("expected ldap url validation error, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsLDAPBindDNWithoutPasswordRef(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"directory": {
					Type:       IdentityProviderTypeLDAP,
					URL:        "ldap://ldap.example.com:389",
					BaseDN:     "dc=example,dc=com",
					BindDN:     "cn=iket-reader,ou=svc,dc=example,dc=com",
					UserFilter: "(uid={{username}})",
				},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "bind_password_ref") {
		t.Fatalf("expected ldap bind_password_ref validation error, got %v", err)
	}
}

func TestIdentityConfigRuleRejectsLDAPBindStrategyUsingNonLDAPProvider(t *testing.T) {
	cfg := &Config{
		Server: ServerConfig{Port: 8080},
		Identity: IdentityConfig{
			Providers: map[string]IdentityProviderConfig{
				"main": {
					Type:   IdentityProviderTypeOIDC,
					Issuer: "https://iam.example.com/realms/prod",
				},
			},
		},
		Auth: AuthConfig{
			Strategies: map[string]AuthStrategyConfig{
				"ldap_users": {
					Type:     AuthStrategyTypeLDAPBind,
					Provider: "main",
				},
			},
		},
	}

	err := NewConfigValidator().Validate(cfg)
	if err == nil || !strings.Contains(err.Error(), "ldap_bind strategies must reference an ldap identity provider") {
		t.Fatalf("expected ldap strategy provider validation error, got %v", err)
	}
}
