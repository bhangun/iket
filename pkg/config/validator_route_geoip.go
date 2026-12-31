package config

import "strings"

func validateRouteGeoIPPolicy(ctx serviceValidationContext) error {
	policy := ctx.route.GeoIPPolicy
	if policy == nil || geoIPPolicyIsEmpty(*policy) {
		return nil
	}
	hasMode := strings.TrimSpace(policy.Mode) != ""
	hasRules := geoIPPolicyHasRules(*policy)
	mode := NormalizeGeoIPPolicyMode(policy.Mode)
	switch mode {
	case GeoIPPolicyModeEnforce, GeoIPPolicyModeAudit:
	default:
		return validationError(ctx.routeField("geoIPPolicy.mode"), "geoIPPolicy.mode must be enforce or audit")
	}
	if hasMode && !hasRules {
		return validationError(ctx.routeField("geoIPPolicy.mode"), "geoIPPolicy.mode requires at least one geoIP condition")
	}
	if !ctx.cfg.Security.GeoIP.Enabled {
		return validationError(ctx.routeField("geoIPPolicy"), "geoIPPolicy requires security.geoip.enabled")
	}

	checks := []struct {
		field   string
		values  []string
		message string
	}{
		{field: "geoIPPolicy.allowedCountries", values: policy.AllowedCountries, message: "geoIPPolicy.allowedCountries must not contain empty values"},
		{field: "geoIPPolicy.deniedCountries", values: policy.DeniedCountries, message: "geoIPPolicy.deniedCountries must not contain empty values"},
		{field: "geoIPPolicy.allowedRegions", values: policy.AllowedRegions, message: "geoIPPolicy.allowedRegions must not contain empty values"},
		{field: "geoIPPolicy.deniedRegions", values: policy.DeniedRegions, message: "geoIPPolicy.deniedRegions must not contain empty values"},
		{field: "geoIPPolicy.allowedASNs", values: policy.AllowedASNs, message: "geoIPPolicy.allowedASNs must not contain empty values"},
		{field: "geoIPPolicy.deniedASNs", values: policy.DeniedASNs, message: "geoIPPolicy.deniedASNs must not contain empty values"},
		{field: "geoIPPolicy.allowedOrganizations", values: policy.AllowedOrganizations, message: "geoIPPolicy.allowedOrganizations must not contain empty values"},
		{field: "geoIPPolicy.deniedOrganizations", values: policy.DeniedOrganizations, message: "geoIPPolicy.deniedOrganizations must not contain empty values"},
	}
	for _, check := range checks {
		if err := validateNonEmptyStringSlice(ctx.routeField(check.field), check.values, check.message); err != nil {
			return err
		}
	}

	conflicts := []struct {
		field   string
		allow   []string
		deny    []string
		message string
	}{
		{field: "geoIPPolicy.allowedCountries", allow: policy.AllowedCountries, deny: policy.DeniedCountries, message: "geoIPPolicy country allow and deny lists must not overlap"},
		{field: "geoIPPolicy.allowedRegions", allow: policy.AllowedRegions, deny: policy.DeniedRegions, message: "geoIPPolicy region allow and deny lists must not overlap"},
		{field: "geoIPPolicy.allowedASNs", allow: policy.AllowedASNs, deny: policy.DeniedASNs, message: "geoIPPolicy ASN allow and deny lists must not overlap"},
		{field: "geoIPPolicy.allowedOrganizations", allow: policy.AllowedOrganizations, deny: policy.DeniedOrganizations, message: "geoIPPolicy organization allow and deny lists must not overlap"},
	}
	for _, conflict := range conflicts {
		if geoIPListsOverlap(conflict.allow, conflict.deny) {
			return validationError(ctx.routeField(conflict.field), conflict.message)
		}
	}
	return nil
}

func geoIPPolicyIsEmpty(policy GeoIPPolicyConfig) bool {
	return strings.TrimSpace(policy.Mode) == "" && !geoIPPolicyHasRules(policy)
}

func geoIPPolicyHasRules(policy GeoIPPolicyConfig) bool {
	return policy.RequireGeoIP ||
		len(policy.AllowedCountries) > 0 ||
		len(policy.DeniedCountries) > 0 ||
		len(policy.AllowedRegions) > 0 ||
		len(policy.DeniedRegions) > 0 ||
		len(policy.AllowedASNs) > 0 ||
		len(policy.DeniedASNs) > 0 ||
		len(policy.AllowedOrganizations) > 0 ||
		len(policy.DeniedOrganizations) > 0
}

func geoIPListsOverlap(allow []string, deny []string) bool {
	if len(allow) == 0 || len(deny) == 0 {
		return false
	}
	allowed := make(map[string]struct{}, len(allow))
	for _, value := range allow {
		normalized := normalizeGeoIPPolicyValue(value)
		if normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	for _, value := range deny {
		if _, ok := allowed[normalizeGeoIPPolicyValue(value)]; ok {
			return true
		}
	}
	return false
}

func normalizeGeoIPPolicyValue(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
