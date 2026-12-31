package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/errors"
)

type identityProviderConfigValidator func(field string, provider IdentityProviderConfig) error

func validateIdentityConfig(cfg *Config) error {
	for _, name := range sortedStringMapKeys(cfg.Identity.Providers) {
		provider := cfg.Identity.Providers[name]
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			return errors.NewValidationError("identity.providers", "identity providers require a non-empty name")
		}
		if err := validateIdentityProviderConfig("identity.providers."+trimmedName, provider); err != nil {
			return err
		}
	}
	for _, name := range sortedStringMapKeys(cfg.Identity.ClaimMaps) {
		claimMap := cfg.Identity.ClaimMaps[name]
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			return errors.NewValidationError("identity.claim_maps", "identity claim maps require a non-empty name")
		}
		if err := validateIdentityClaimMap("identity.claim_maps."+trimmedName, claimMap); err != nil {
			return err
		}
	}
	for _, name := range sortedStringMapKeys(cfg.Auth.Strategies) {
		strategy := cfg.Auth.Strategies[name]
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			return errors.NewValidationError("auth.strategies", "auth strategies require a non-empty name")
		}
		if err := validateAuthStrategyConfig(cfg, "auth.strategies."+trimmedName, strategy); err != nil {
			return err
		}
	}
	for _, name := range sortedStringMapKeys(cfg.Authorization.Policies) {
		policy := cfg.Authorization.Policies[name]
		trimmedName := strings.TrimSpace(name)
		if trimmedName == "" {
			return errors.NewValidationError("authorization.policies", "authorization policies require a non-empty name")
		}
		if err := validateAuthorizationPolicyConfig("authorization.policies."+trimmedName, policy); err != nil {
			return err
		}
	}
	return nil
}

func validateIdentityProviderConfig(field string, provider IdentityProviderConfig) error {
	providerType := strings.TrimSpace(provider.Type)
	if providerType == "" {
		return errors.NewValidationError(field+".type", "provider type is required")
	}
	definition, ok := identityProviderTypeDefinitionFor(providerType)
	if !ok {
		return errors.NewValidationError(field+".type", "provider type must be one of: "+strings.Join(KnownIdentityProviderTypes(), ", "))
	}
	if err := validateOptionalURLFields(field, []validationStringField{
		{Name: "issuer", Value: provider.Issuer},
		{Name: "jwks_uri", Value: provider.JWKSURI},
		{Name: "introspection_uri", Value: provider.IntrospectionURI},
		{Name: "url", Value: provider.URL},
	}); err != nil {
		return err
	}
	if definition.Validator != nil {
		if err := definition.Validator(field, provider); err != nil {
			return err
		}
	}
	if ref := strings.TrimSpace(provider.ClientSecretRef); ref != "" {
		if _, err := ResolveSecretRef(ref); err != nil {
			return errors.NewValidationError(field+".client_secret_ref", "client_secret_ref must resolve from a supported non-empty source")
		}
	}
	return nil
}

func validateOIDCIdentityProviderConfig(field string, provider IdentityProviderConfig) error {
	if strings.TrimSpace(provider.Issuer) == "" {
		return errors.NewValidationError(field+".issuer", "oidc providers require issuer")
	}
	return nil
}

func validateOAuth2IdentityProviderConfig(field string, provider IdentityProviderConfig) error {
	if strings.TrimSpace(provider.IntrospectionURI) == "" {
		return errors.NewValidationError(field+".introspection_uri", "oauth2 providers require introspection_uri")
	}
	return nil
}

func validateLDAPIdentityProviderConfig(field string, provider IdentityProviderConfig) error {
	ldapURL := strings.TrimSpace(provider.URL)
	if ldapURL == "" {
		return errors.NewValidationError(field+".url", "ldap providers require url")
	}
	parsed, err := url.Parse(ldapURL)
	if err != nil || parsed.Host == "" {
		return errors.NewValidationError(field+".url", "ldap provider url must include scheme and host")
	}
	switch strings.ToLower(parsed.Scheme) {
	case "ldap", "ldaps":
	default:
		return errors.NewValidationError(field+".url", "ldap provider url must use ldap:// or ldaps://")
	}

	userFilter := strings.TrimSpace(provider.UserFilter)
	userDNTemplate := strings.TrimSpace(provider.UserDNTemplate)
	if userFilter == "" && userDNTemplate == "" {
		return errors.NewValidationError(field+".user_filter", "ldap providers require user_filter or user_dn_template")
	}
	if userFilter != "" {
		if strings.TrimSpace(provider.BaseDN) == "" {
			return errors.NewValidationError(field+".base_dn", "ldap providers using user_filter require base_dn")
		}
		if !strings.Contains(userFilter, "{{username}}") {
			return errors.NewValidationError(field+".user_filter", "ldap user_filter must include {{username}}")
		}
	}
	if userDNTemplate != "" && !strings.Contains(userDNTemplate, "{{username}}") {
		return errors.NewValidationError(field+".user_dn_template", "ldap user_dn_template must include {{username}}")
	}

	if strings.TrimSpace(provider.BindDN) != "" && strings.TrimSpace(provider.BindPasswordRef) == "" {
		return errors.NewValidationError(field+".bind_password_ref", "ldap providers with bind_dn require bind_password_ref")
	}
	if ref := strings.TrimSpace(provider.BindPasswordRef); ref != "" {
		if _, err := ResolveSecretRef(ref); err != nil {
			return errors.NewValidationError(field+".bind_password_ref", "bind_password_ref must resolve from a supported non-empty source")
		}
	}
	if groupFilter := strings.TrimSpace(provider.GroupFilter); groupFilter != "" {
		if !strings.Contains(groupFilter, "{{dn}}") && !strings.Contains(groupFilter, "{{username}}") {
			return errors.NewValidationError(field+".group_filter", "ldap group_filter must include {{dn}} or {{username}}")
		}
		if strings.TrimSpace(provider.GroupBaseDN) == "" && strings.TrimSpace(provider.BaseDN) == "" {
			return errors.NewValidationError(field+".group_base_dn", "ldap group_filter requires group_base_dn or base_dn")
		}
	}
	if err := validateStringSliceFields(field, []validationStringSliceField{
		{Name: "attributes", Values: provider.Attributes},
	}, func(name string) string {
		return name + " must not contain empty values"
	}); err != nil {
		return err
	}
	if err := validateOptionalNonBlankStringFields(field, []validationStringField{
		{Name: "subject_attribute", Value: provider.SubjectAttribute},
		{Name: "username_attribute", Value: provider.UsernameAttribute},
		{Name: "email_attribute", Value: provider.EmailAttribute},
		{Name: "groups_attribute", Value: provider.GroupsAttribute},
		{Name: "roles_attribute", Value: provider.RolesAttribute},
		{Name: "group_name_attribute", Value: provider.GroupNameAttribute},
	}); err != nil {
		return err
	}
	return nil
}

func validateIdentityClaimMap(field string, claimMap IdentityClaimMap) error {
	if strings.TrimSpace(claimMap.Subject) == "" {
		return errors.NewValidationError(field+".subject", "claim map subject is required")
	}
	if err := validateStringSliceFields(field, []validationStringSliceField{
		{Name: "tenant", Values: claimMap.Tenant},
		{Name: "scopes", Values: claimMap.Scopes},
		{Name: "roles", Values: claimMap.Roles},
		{Name: "groups", Values: claimMap.Groups},
	}, func(string) string {
		return "claim paths must not contain empty values"
	}); err != nil {
		return err
	}
	for _, customKey := range sortedStringMapKeys(claimMap.Custom) {
		values := claimMap.Custom[customKey]
		if strings.TrimSpace(customKey) == "" {
			return errors.NewValidationError(field+".custom", "custom claim map keys must not be empty")
		}
		for _, value := range values {
			if strings.TrimSpace(value) == "" {
				return errors.NewValidationError(field+".custom."+customKey, "custom claim paths must not contain empty values")
			}
		}
	}
	return nil
}

func validateAuthStrategyConfig(cfg *Config, field string, strategy AuthStrategyConfig) error {
	strategyType := strings.TrimSpace(strategy.Type)
	if strategyType == "" {
		return errors.NewValidationError(field+".type", "strategy type is required")
	}
	definition, ok := authStrategyTypeDefinitionFor(strategyType)
	if !ok {
		return errors.NewValidationError(field+".type", "strategy type must be one of: "+strings.Join(KnownAuthStrategyTypes(), ", "))
	}
	if cacheTTL := strings.TrimSpace(strategy.CacheTTL); cacheTTL != "" {
		if _, err := time.ParseDuration(cacheTTL); err != nil {
			return errors.NewValidationError(field+".cache_ttl", "cache_ttl must use a valid duration format")
		}
	}
	if err := validateAuthStrategyProviderReference(cfg, field, strategy, definition); err != nil {
		return err
	}
	if strings.TrimSpace(strategy.ClaimMap) != "" {
		if _, _, err := resolveIdentityClaimMapReference(cfg, field+".claim_map", strategy.ClaimMap); err != nil {
			return err
		}
	}
	for _, audience := range strategy.AllowedAudiences {
		if strings.TrimSpace(audience) == "" {
			return errors.NewValidationError(field+".allowed_audiences", "allowed audiences must not contain empty values")
		}
	}
	for _, algorithm := range strategy.AllowedAlgorithms {
		if strings.TrimSpace(algorithm) == "" {
			return errors.NewValidationError(field+".allowed_algorithms", "allowed algorithms must not contain empty values")
		}
	}
	if strings.TrimSpace(strategy.Header) == "" && strategyType == AuthStrategyTypeAPIKey {
		// allow plugin defaults, no validation needed
	}
	return nil
}

func validateAuthStrategyProviderReference(cfg *Config, field string, strategy AuthStrategyConfig, definition authStrategyTypeDefinition) error {
	requirement := definition.Provider
	if !requirement.Required {
		return nil
	}
	if strings.TrimSpace(strategy.Provider) == "" {
		return errors.NewValidationError(field+".provider", "provider is required for federated auth strategies")
	}
	provider, _, err := resolveIdentityProviderReference(cfg, field+".provider", strategy.Provider)
	if err != nil {
		return err
	}
	if !requirement.allowsProviderType(provider.Type) {
		return errors.NewValidationError(field+".provider", requirement.providerTypeMismatchMessage(definition.Type))
	}
	return nil
}

func validateAuthorizationPolicyConfig(field string, policy AuthorizationPolicyConfig) error {
	if err := validateAuthorizationCondition(field, policy); err != nil {
		return err
	}
	return nil
}

func validateAuthorizationCondition(field string, condition AuthorizationCondition) error {
	if err := validateStringSliceFields(field, []validationStringSliceField{
		{Name: "scopes_any", Values: condition.ScopesAny},
		{Name: "scopes_all", Values: condition.ScopesAll},
		{Name: "roles_any", Values: condition.RolesAny},
		{Name: "roles_all", Values: condition.RolesAll},
		{Name: "groups_any", Values: condition.GroupsAny},
		{Name: "client_ids", Values: condition.ClientIDs},
		{Name: "tenants", Values: condition.Tenants},
	}, func(name string) string {
		return name + " must not contain empty values"
	}); err != nil {
		return err
	}
	for _, key := range sortedStringMapKeys(condition.ClaimsMatch) {
		value := condition.ClaimsMatch[key]
		if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return errors.NewValidationError(field+".claims_match", "claims_match must not contain empty keys or values")
		}
	}
	for i, child := range condition.AllOf {
		if err := validateAuthorizationCondition(fmt.Sprintf("%s.all_of[%d]", field, i), child); err != nil {
			return err
		}
	}
	for i, child := range condition.AnyOf {
		if err := validateAuthorizationCondition(fmt.Sprintf("%s.any_of[%d]", field, i), child); err != nil {
			return err
		}
	}
	if condition.Not != nil {
		if err := validateAuthorizationCondition(field+".not", *condition.Not); err != nil {
			return err
		}
	}
	return nil
}
