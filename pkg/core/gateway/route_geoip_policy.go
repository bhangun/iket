package gateway

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/bhangun/iket/pkg/config"
)

const geoIPPolicyAuditReason = "geoip_policy_audit"

func enforceGeoIPPolicy(g *Gateway, req *http.Request, route config.RouterConfig) error {
	policy := route.GeoIPPolicy
	if policy == nil || geoIPPolicyEmpty(*policy) {
		return nil
	}
	if err := evaluateGeoIPPolicy(req, route); err != nil {
		if config.NormalizeGeoIPPolicyMode(policy.Mode) == config.GeoIPPolicyModeAudit {
			if g != nil {
				g.RecordPolicyHit(route, geoIPPolicyAuditReason)
			}
			return nil
		}
		return err
	}
	return nil
}

func evaluateGeoIPPolicy(req *http.Request, route config.RouterConfig) error {
	policy := route.GeoIPPolicy
	if policy == nil || geoIPPolicyEmpty(*policy) {
		return nil
	}

	info, ok := GetGeoIP(req)
	if !ok || info.Empty() {
		if policy.RequireGeoIP || geoIPPolicyHasAllowList(*policy) {
			return fmt.Errorf("geoip data is required by route geoIPPolicy")
		}
		return nil
	}

	if err := enforceGeoIPFieldPolicy("country", info.Country, policy.AllowedCountries, policy.DeniedCountries); err != nil {
		return err
	}
	if err := enforceGeoIPFieldPolicy("region", info.Region, policy.AllowedRegions, policy.DeniedRegions); err != nil {
		return err
	}
	if err := enforceGeoIPFieldPolicy("asn", info.ASN, policy.AllowedASNs, policy.DeniedASNs); err != nil {
		return err
	}
	return enforceGeoIPFieldPolicy("organization", info.Organization, policy.AllowedOrganizations, policy.DeniedOrganizations)
}

func enforceGeoIPFieldPolicy(field string, value string, allowed []string, denied []string) error {
	value = strings.TrimSpace(value)
	if geoIPValueInList(value, denied) {
		return fmt.Errorf("geoip %s %q is denied by route geoIPPolicy", field, value)
	}
	if len(allowed) == 0 {
		return nil
	}
	if value == "" {
		return fmt.Errorf("geoip %s is required by route geoIPPolicy", field)
	}
	if !geoIPValueInList(value, allowed) {
		return fmt.Errorf("geoip %s %q is not allowed by route geoIPPolicy", field, value)
	}
	return nil
}

func geoIPValueInList(value string, values []string) bool {
	normalized := normalizeGeoIPRuntimePolicyValue(value)
	if normalized == "" {
		return false
	}
	for _, candidate := range values {
		if normalized == normalizeGeoIPRuntimePolicyValue(candidate) {
			return true
		}
	}
	return false
}

func geoIPPolicyEmpty(policy config.GeoIPPolicyConfig) bool {
	return !policy.RequireGeoIP &&
		len(policy.AllowedCountries) == 0 &&
		len(policy.DeniedCountries) == 0 &&
		len(policy.AllowedRegions) == 0 &&
		len(policy.DeniedRegions) == 0 &&
		len(policy.AllowedASNs) == 0 &&
		len(policy.DeniedASNs) == 0 &&
		len(policy.AllowedOrganizations) == 0 &&
		len(policy.DeniedOrganizations) == 0
}

func geoIPPolicyHasAllowList(policy config.GeoIPPolicyConfig) bool {
	return len(policy.AllowedCountries) > 0 ||
		len(policy.AllowedRegions) > 0 ||
		len(policy.AllowedASNs) > 0 ||
		len(policy.AllowedOrganizations) > 0
}

func normalizeGeoIPRuntimePolicyValue(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}
