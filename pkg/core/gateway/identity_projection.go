package gateway

import (
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
	"github.com/bhangun/iket/pkg/core/authcontext"
)

func applyIdentityProjectionHeaders(headers http.Header, route config.RouterConfig, identity authcontext.IdentityContext) {
	projection := resolveEffectiveIdentityProjection(route)
	if projection == nil {
		return
	}

	joinWith := projection.JoinWith
	if strings.TrimSpace(joinWith) == "" {
		joinWith = ","
	}

	setProjectedHeader(headers, projection.SubjectHeader, identity.Subject)
	setProjectedHeader(headers, projection.TenantHeader, identity.Tenant)
	setProjectedHeader(headers, projection.ClientIDHeader, identity.ClientID)
	setProjectedHeader(headers, projection.IssuerHeader, identity.Issuer)
	setProjectedHeader(headers, projection.ProviderHeader, identity.Provider)
	setProjectedHeader(headers, projection.AuthMethodHeader, identity.AuthenticationMethod)
	setProjectedHeader(headers, projection.RolesHeader, strings.Join(identity.Roles, joinWith))
	setProjectedHeader(headers, projection.GroupsHeader, strings.Join(identity.Groups, joinWith))
	setProjectedHeader(headers, projection.ScopesHeader, strings.Join(identity.Scopes, joinWith))

	for attribute, headerName := range projection.AttributeHeaders {
		setProjectedHeader(headers, headerName, identity.Attributes[attribute])
	}
}

func BuildIdentityProjectionHeaders(route config.RouterConfig, identity authcontext.IdentityContext) http.Header {
	headers := http.Header{}
	applyIdentityProjectionHeaders(headers, route, identity)
	return headers
}

func resolveEffectiveIdentityProjection(route config.RouterConfig) *config.IdentityProjectionConfig {
	effective := config.IdentityProjectionConfig{}
	applied := false

	for _, presetName := range route.IdentityProjectionPresetChain {
		if preset := resolveNamedIdentityProjectionPreset(route, presetName); preset != nil {
			effective = applyIdentityProjectionPreset(effective, *preset)
			applied = true
		}
	}
	if preset := resolveIdentityProjectionPreset(route); preset != nil {
		effective = applyIdentityProjectionPreset(effective, *preset)
		applied = true
	}
	if route.IdentityProjection != nil {
		effective = applyIdentityProjectionPreset(effective, *route.IdentityProjection)
		applied = true
	}
	if !applied {
		return nil
	}
	return &effective
}

func resolveIdentityProjectionPreset(route config.RouterConfig) *config.IdentityProjectionPreset {
	resolvedName := strings.TrimSpace(route.IdentityProjectionPreset)
	if resolvedName == "" || len(route.IdentityProjectionPresets) == 0 {
		return nil
	}
	for configuredName, preset := range route.IdentityProjectionPresets {
		if strings.EqualFold(strings.TrimSpace(configuredName), resolvedName) {
			presetCopy := preset
			return &presetCopy
		}
	}
	return nil
}

func resolveNamedIdentityProjectionPreset(route config.RouterConfig, presetName string) *config.IdentityProjectionPreset {
	resolvedName := strings.TrimSpace(presetName)
	if resolvedName == "" || len(route.IdentityProjectionPresets) == 0 {
		return nil
	}
	for configuredName, preset := range route.IdentityProjectionPresets {
		if strings.EqualFold(strings.TrimSpace(configuredName), resolvedName) {
			presetCopy := preset
			return &presetCopy
		}
	}
	return nil
}

func applyIdentityProjectionPreset(base config.IdentityProjectionConfig, preset config.IdentityProjectionPreset) config.IdentityProjectionConfig {
	if strings.TrimSpace(preset.SubjectHeader) != "" {
		base.SubjectHeader = preset.SubjectHeader
	}
	if strings.TrimSpace(preset.TenantHeader) != "" {
		base.TenantHeader = preset.TenantHeader
	}
	if strings.TrimSpace(preset.RolesHeader) != "" {
		base.RolesHeader = preset.RolesHeader
	}
	if strings.TrimSpace(preset.GroupsHeader) != "" {
		base.GroupsHeader = preset.GroupsHeader
	}
	if strings.TrimSpace(preset.ScopesHeader) != "" {
		base.ScopesHeader = preset.ScopesHeader
	}
	if strings.TrimSpace(preset.ClientIDHeader) != "" {
		base.ClientIDHeader = preset.ClientIDHeader
	}
	if strings.TrimSpace(preset.IssuerHeader) != "" {
		base.IssuerHeader = preset.IssuerHeader
	}
	if strings.TrimSpace(preset.ProviderHeader) != "" {
		base.ProviderHeader = preset.ProviderHeader
	}
	if strings.TrimSpace(preset.AuthMethodHeader) != "" {
		base.AuthMethodHeader = preset.AuthMethodHeader
	}
	if len(preset.AttributeHeaders) > 0 {
		if base.AttributeHeaders == nil {
			base.AttributeHeaders = map[string]string{}
		}
		for key, value := range preset.AttributeHeaders {
			base.AttributeHeaders[key] = value
		}
	}
	if strings.TrimSpace(preset.JoinWith) != "" {
		base.JoinWith = preset.JoinWith
	}
	return base
}

func setProjectedHeader(headers http.Header, headerName, value string) {
	headerName = strings.TrimSpace(headerName)
	if headerName == "" || strings.TrimSpace(value) == "" {
		return
	}
	headers.Set(headerName, value)
}
