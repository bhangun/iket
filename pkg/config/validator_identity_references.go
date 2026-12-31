package config

import (
	"fmt"
	"strings"
)

func resolveIdentityProviderReference(cfg *Config, field, rawName string) (IdentityProviderConfig, string, error) {
	provider, name, ok := lookupNamedConfigReference(cfg.Identity.Providers, rawName)
	if !ok {
		return IdentityProviderConfig{}, name, validationError(field, fmt.Sprintf("unknown identity provider: %s", name))
	}
	return provider, name, nil
}

func resolveIdentityClaimMapReference(cfg *Config, field, rawName string) (IdentityClaimMap, string, error) {
	claimMap, name, ok := lookupNamedConfigReference(cfg.Identity.ClaimMaps, rawName)
	if !ok {
		return IdentityClaimMap{}, name, validationError(field, fmt.Sprintf("unknown identity claim map: %s", name))
	}
	return claimMap, name, nil
}

func resolveAuthStrategyReference(cfg *Config, field, rawName string) (AuthStrategyConfig, string, error) {
	strategy, name, ok := lookupNamedConfigReference(cfg.Auth.Strategies, rawName)
	if !ok {
		return AuthStrategyConfig{}, name, validationError(field, fmt.Sprintf("unknown auth strategy: %s", name))
	}
	return strategy, name, nil
}

func resolveAuthorizationPolicyReference(cfg *Config, field, rawName string) (AuthorizationPolicyConfig, string, error) {
	policy, name, ok := lookupNamedConfigReference(cfg.Authorization.Policies, rawName)
	if !ok {
		return AuthorizationPolicyConfig{}, name, validationError(field, fmt.Sprintf("unknown authorization policy: %s", name))
	}
	return policy, name, nil
}

func lookupNamedConfigReference[V any](values map[string]V, rawName string) (V, string, bool) {
	name := strings.TrimSpace(rawName)
	value, ok := values[name]
	return value, name, ok
}
