package config

import "strings"

const (
	IdentityProviderTypeOIDC   = "oidc"
	IdentityProviderTypeOAuth2 = "oauth2"
	IdentityProviderTypeMTLS   = "mtls"
	IdentityProviderTypeAPIKey = "api_key"
	IdentityProviderTypeLDAP   = "ldap"
)

const (
	AuthStrategyTypeAnonymous           = "anonymous"
	AuthStrategyTypeOIDCJWT             = "oidc_jwt"
	AuthStrategyTypeOAuth2Introspection = "oauth2_introspection"
	AuthStrategyTypeAPIKey              = "api_key"
	AuthStrategyTypeMTLS                = "mtls"
	AuthStrategyTypeLDAPBind            = "ldap_bind"
)

type identityProviderTypeDefinition struct {
	Type      string
	Validator identityProviderConfigValidator
}

type authStrategyTypeDefinition struct {
	Type     string
	Provider authStrategyProviderRequirement
}

type authStrategyProviderRequirement struct {
	Required             bool
	AllowedProviderTypes []string
	TypeMismatchMessage  string
}

func identityProviderTypeDefinitions() []identityProviderTypeDefinition {
	return []identityProviderTypeDefinition{
		{Type: IdentityProviderTypeOIDC, Validator: validateOIDCIdentityProviderConfig},
		{Type: IdentityProviderTypeOAuth2, Validator: validateOAuth2IdentityProviderConfig},
		{Type: IdentityProviderTypeMTLS},
		{Type: IdentityProviderTypeAPIKey},
		{Type: IdentityProviderTypeLDAP, Validator: validateLDAPIdentityProviderConfig},
	}
}

func authStrategyTypeDefinitions() []authStrategyTypeDefinition {
	return []authStrategyTypeDefinition{
		{Type: AuthStrategyTypeAnonymous},
		{Type: AuthStrategyTypeOIDCJWT, Provider: authStrategyProviderRequirement{Required: true}},
		{Type: AuthStrategyTypeOAuth2Introspection, Provider: authStrategyProviderRequirement{Required: true}},
		{Type: AuthStrategyTypeAPIKey},
		{Type: AuthStrategyTypeMTLS},
		{
			Type: AuthStrategyTypeLDAPBind,
			Provider: authStrategyProviderRequirement{
				Required:             true,
				AllowedProviderTypes: []string{IdentityProviderTypeLDAP},
				TypeMismatchMessage:  "ldap_bind strategies must reference an ldap identity provider",
			},
		},
	}
}

func identityProviderTypeDefinitionFor(providerType string) (identityProviderTypeDefinition, bool) {
	providerType = strings.TrimSpace(providerType)
	for _, definition := range identityProviderTypeDefinitions() {
		if definition.Type == providerType {
			return definition, true
		}
	}
	return identityProviderTypeDefinition{}, false
}

func authStrategyTypeDefinitionFor(strategyType string) (authStrategyTypeDefinition, bool) {
	strategyType = strings.TrimSpace(strategyType)
	for _, definition := range authStrategyTypeDefinitions() {
		if definition.Type == strategyType {
			return definition, true
		}
	}
	return authStrategyTypeDefinition{}, false
}

func (requirement authStrategyProviderRequirement) allowsProviderType(providerType string) bool {
	if len(requirement.AllowedProviderTypes) == 0 {
		return true
	}
	providerType = strings.TrimSpace(providerType)
	for _, allowed := range requirement.AllowedProviderTypes {
		if allowed == providerType {
			return true
		}
	}
	return false
}

func (requirement authStrategyProviderRequirement) providerTypeMismatchMessage(strategyType string) string {
	if strings.TrimSpace(requirement.TypeMismatchMessage) != "" {
		return requirement.TypeMismatchMessage
	}
	return strategyType + " strategies must reference provider type: " + strings.Join(requirement.AllowedProviderTypes, ", ")
}

func KnownIdentityProviderTypes() []string {
	definitions := identityProviderTypeDefinitions()
	out := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		out = append(out, definition.Type)
	}
	return out
}

func KnownAuthStrategyTypes() []string {
	definitions := authStrategyTypeDefinitions()
	out := make([]string, 0, len(definitions))
	for _, definition := range definitions {
		out = append(out, definition.Type)
	}
	return out
}
