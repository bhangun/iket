package config

import "strings"

func validateRouteIdentityProjection(ctx serviceValidationContext) error {
	route := ctx.route
	if err := validateIdentityProjectionPresetMap(ctx.routeField("identityProjectionPresets"), route.IdentityProjectionPresets); err != nil {
		return err
	}
	if presetName := strings.TrimSpace(route.IdentityProjectionPreset); presetName != "" {
		if !ctx.hasIdentityProjectionPreset(presetName) {
			return validationError(ctx.routeField("identityProjectionPreset"), "identityProjectionPreset must reference a defined identityProjectionPresets entry")
		}
	}
	for _, presetName := range route.IdentityProjectionPresetChain {
		resolvedName := strings.TrimSpace(presetName)
		if resolvedName == "" {
			return validationError(ctx.routeField("identityProjectionPresetChain"), "identityProjectionPresetChain must not contain empty preset names")
		}
		if !ctx.hasIdentityProjectionPreset(resolvedName) {
			return validationError(ctx.routeField("identityProjectionPresetChain"), "identityProjectionPresetChain must reference defined identityProjectionPresets entries")
		}
	}
	projection := route.IdentityProjection
	if projection == nil && strings.TrimSpace(route.IdentityProjectionPreset) == "" && len(route.IdentityProjectionPresetChain) == 0 {
		return nil
	}

	if strings.TrimSpace(route.AuthStrategy) == "" && strings.TrimSpace(route.AuthPlugin) == "" && !route.RequireAuth {
		return validationError(ctx.routeField("identityProjection"), "identityProjection requires requireAuth, auth_strategy, or auth_plugin")
	}
	if projection != nil {
		if err := validateIdentityProjectionPresetField(ctx.routeField("identityProjection"), *projection); err != nil {
			return err
		}
	}
	if projection == nil && strings.TrimSpace(route.IdentityProjectionPreset) == "" && len(route.IdentityProjectionPresetChain) == 0 {
		return validationError(ctx.routeField("identityProjection"), "identityProjection must configure at least one header")
	}
	if projection == nil && strings.TrimSpace(route.IdentityProjectionPreset) != "" {
		return nil
	}
	if projection == nil && len(route.IdentityProjectionPresetChain) > 0 {
		return nil
	}
	if !identityProjectionHasHeaders(*projection) && strings.TrimSpace(route.IdentityProjectionPreset) == "" && len(route.IdentityProjectionPresetChain) == 0 {
		return validationError(ctx.routeField("identityProjection"), "identityProjection must configure at least one header")
	}
	return nil
}

func validateOptionalHeaderName(field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if strings.ContainsAny(value, " \t\r\n:") {
		return validationError(field, "header names must not contain whitespace or colon")
	}
	return nil
}

func validateIdentityProjectionPresetField(field string, projection IdentityProjectionPreset) error {
	if err := validateOptionalHeaderName(field+".subjectHeader", projection.SubjectHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".tenantHeader", projection.TenantHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".rolesHeader", projection.RolesHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".groupsHeader", projection.GroupsHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".scopesHeader", projection.ScopesHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".clientIDHeader", projection.ClientIDHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".issuerHeader", projection.IssuerHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".providerHeader", projection.ProviderHeader); err != nil {
		return err
	}
	if err := validateOptionalHeaderName(field+".authMethodHeader", projection.AuthMethodHeader); err != nil {
		return err
	}
	if err := validateMapKeysNonEmpty(field+".attributeHeaders", projection.AttributeHeaders, "identityProjection.attributeHeaders must not contain empty attribute names"); err != nil {
		return err
	}
	for attribute, header := range projection.AttributeHeaders {
		if strings.TrimSpace(header) == "" {
			return validationError(field+".attributeHeaders", "identityProjection.attributeHeaders must not contain empty header names")
		}
		if err := validateOptionalHeaderName(field+".attributeHeaders["+attribute+"]", header); err != nil {
			return err
		}
	}
	return nil
}

func identityProjectionHasHeaders(projection IdentityProjectionPreset) bool {
	return strings.TrimSpace(projection.SubjectHeader) != "" ||
		strings.TrimSpace(projection.TenantHeader) != "" ||
		strings.TrimSpace(projection.RolesHeader) != "" ||
		strings.TrimSpace(projection.GroupsHeader) != "" ||
		strings.TrimSpace(projection.ScopesHeader) != "" ||
		strings.TrimSpace(projection.ClientIDHeader) != "" ||
		strings.TrimSpace(projection.IssuerHeader) != "" ||
		strings.TrimSpace(projection.ProviderHeader) != "" ||
		strings.TrimSpace(projection.AuthMethodHeader) != "" ||
		len(projection.AttributeHeaders) > 0
}

func (ctx serviceValidationContext) hasIdentityProjectionPreset(name string) bool {
	if _, ok := ctx.route.IdentityProjectionPresets[name]; ok {
		return true
	}
	if _, ok := ctx.service.IdentityProjectionPresets[name]; ok {
		return true
	}
	if _, ok := BuiltinIdentityProjectionPresets()[name]; ok {
		return true
	}
	_, ok := ctx.cfg.IdentityProjectionPresets[name]
	return ok
}
