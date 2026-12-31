package authcontext

import (
	"context"
	"time"
)

type principalContextKey struct{}

// Principal is the normalized authenticated identity exposed by auth plugins.
// Plugin-specific claims may still be available through plugin-local accessors.
type Principal struct {
	Source            string            `json:"source,omitempty" yaml:"source,omitempty"`
	Subject           string            `json:"subject,omitempty" yaml:"subject,omitempty"`
	UserID            string            `json:"user_id,omitempty" yaml:"user_id,omitempty"`
	Username          string            `json:"username,omitempty" yaml:"username,omitempty"`
	Email             string            `json:"email,omitempty" yaml:"email,omitempty"`
	Roles             []string          `json:"roles,omitempty" yaml:"roles,omitempty"`
	Groups            []string          `json:"groups,omitempty" yaml:"groups,omitempty"`
	Scopes            []string          `json:"scopes,omitempty" yaml:"scopes,omitempty"`
	ClientID          string            `json:"client_id,omitempty" yaml:"client_id,omitempty"`
	TenantID          string            `json:"tenant_id,omitempty" yaml:"tenant_id,omitempty"`
	ApplicationID     string            `json:"application_id,omitempty" yaml:"application_id,omitempty"`
	CredentialVersion int64             `json:"credential_version,omitempty" yaml:"credential_version,omitempty"`
	TokenUse          string            `json:"token_use,omitempty" yaml:"token_use,omitempty"`
	Issuer            string            `json:"issuer,omitempty" yaml:"issuer,omitempty"`
	Audience          []string          `json:"audience,omitempty" yaml:"audience,omitempty"`
	ExpiresAt         *time.Time        `json:"expires_at,omitempty" yaml:"expires_at,omitempty"`
	IssuedAt          *time.Time        `json:"issued_at,omitempty" yaml:"issued_at,omitempty"`
	Custom            map[string]string `json:"custom,omitempty" yaml:"custom,omitempty"`
}

type IdentityContext struct {
	Subject              string
	Issuer               string
	Provider             string
	AuthenticationMethod string
	ClientID             string
	Tenant               string
	Roles                []string
	Groups               []string
	Scopes               []string
	Attributes           map[string]string
}

func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	principal = clonePrincipal(principal)
	ctx = context.WithValue(ctx, principalContextKey{}, principal)
	if len(principal.Roles) == 0 {
		return ctx
	}
	return WithRoles(ctx, principal.Roles)
}

func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	if !ok {
		return Principal{}, false
	}
	return clonePrincipal(principal), true
}

func Scopes(ctx context.Context) ([]string, bool) {
	principal, hasPrincipal := PrincipalFromContext(ctx)
	if hasPrincipal {
		return principal.Scopes, true
	}
	if scopes, ok := APIKeyScopes(ctx); ok {
		return scopes, true
	}
	return nil, false
}

func Groups(ctx context.Context) ([]string, bool) {
	principal, hasPrincipal := PrincipalFromContext(ctx)
	if hasPrincipal {
		return principal.Groups, true
	}
	if group, ok := APIKeyGroup(ctx); ok {
		if group == "" {
			return []string{}, true
		}
		return []string{group}, true
	}
	return nil, false
}

func clonePrincipal(principal Principal) Principal {
	principal.Roles = append([]string(nil), principal.Roles...)
	principal.Groups = append([]string(nil), principal.Groups...)
	principal.Scopes = append([]string(nil), principal.Scopes...)
	principal.Audience = append([]string(nil), principal.Audience...)
	principal.ExpiresAt = cloneTime(principal.ExpiresAt)
	principal.IssuedAt = cloneTime(principal.IssuedAt)
	if principal.Custom != nil {
		principal.Custom = cloneStringMap(principal.Custom)
	}
	return principal
}

func cloneTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

func cloneStringMap(value map[string]string) map[string]string {
	copied := make(map[string]string, len(value))
	for key, item := range value {
		copied[key] = item
	}
	return copied
}

func IdentityContextFromPrincipal(principal Principal) IdentityContext {
	identity := IdentityContext{
		Subject:              principal.Subject,
		Issuer:               principal.Issuer,
		Provider:             principal.Issuer,
		AuthenticationMethod: principal.Source,
		ClientID:             principal.ClientID,
		Roles:                append([]string(nil), principal.Roles...),
		Groups:               append([]string(nil), principal.Groups...),
		Scopes:               append([]string(nil), principal.Scopes...),
		Attributes:           cloneStringMap(principal.Custom),
	}
	if identity.Subject == "" {
		identity.Subject = principal.UserID
	}
	if identity.Attributes == nil {
		identity.Attributes = map[string]string{}
	}
	if tenant := principal.Custom["tenant"]; tenant != "" {
		identity.Tenant = tenant
	}
	return identity
}

func IdentityContextFromContext(ctx context.Context) (IdentityContext, bool) {
	principal, ok := PrincipalFromContext(ctx)
	if !ok {
		return IdentityContext{}, false
	}
	return IdentityContextFromPrincipal(principal), true
}
