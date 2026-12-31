package config

import (
	"fmt"
	"strings"
)

func validateGeoIPConfig(geoIP GeoIPConfig) error {
	if !geoIP.Enabled {
		return nil
	}

	provider := NormalizeGeoIPProvider(geoIP.Provider)
	switch provider {
	case GeoIPProviderTrustedHeaders, GeoIPProviderMaxMind, GeoIPProviderMMDB, GeoIPProviderBoth, GeoIPProviderPlugin:
	default:
		return validationError("security.geoip.provider", "geoip provider must be one of trusted_headers, maxmind, mmdb, plugin, or both")
	}

	if provider == GeoIPProviderPlugin && strings.TrimSpace(geoIP.Plugin) == "" {
		return validationError("security.geoip.plugin", "plugin is required when geoip provider is plugin")
	}
	if GeoIPProviderUsesMaxMind(provider) &&
		strings.TrimSpace(geoIP.Plugin) == "" &&
		strings.TrimSpace(geoIP.DatabasePath) == "" &&
		strings.TrimSpace(geoIP.ASNDatabasePath) == "" {
		return validationError("security.geoip.databasePath", "databasePath, asnDatabasePath, or plugin is required when geoip provider uses maxmind/mmdb")
	}

	if err := validateGeoIPHeaderList("security.geoip.trustedHeaders.country", geoIP.TrustedHeaders.Country); err != nil {
		return err
	}
	if err := validateGeoIPHeaderList("security.geoip.trustedHeaders.region", geoIP.TrustedHeaders.Region); err != nil {
		return err
	}
	if err := validateGeoIPHeaderList("security.geoip.trustedHeaders.city", geoIP.TrustedHeaders.City); err != nil {
		return err
	}
	if err := validateGeoIPHeaderList("security.geoip.trustedHeaders.asn", geoIP.TrustedHeaders.ASN); err != nil {
		return err
	}
	return validateGeoIPHeaderList("security.geoip.trustedHeaders.organization", geoIP.TrustedHeaders.Organization)
}

func validateGeoIPHeaderList(field string, headers []string) error {
	for i, header := range headers {
		if strings.TrimSpace(header) == "" {
			return validationError(field, "geoip trusted header names must not be empty")
		}
		if err := validateOptionalHeaderName(fmt.Sprintf("%s[%d]", field, i), header); err != nil {
			return err
		}
	}
	return nil
}
