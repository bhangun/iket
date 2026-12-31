package config

import "strings"

const (
	GeoIPProviderTrustedHeaders = "trusted_headers"
	GeoIPProviderMaxMind        = "maxmind"
	GeoIPProviderMMDB           = "mmdb"
	GeoIPProviderBoth           = "both"
	GeoIPProviderPlugin         = "plugin"
)

// GeoIPConfig controls optional request geolocation enrichment.
type GeoIPConfig struct {
	Enabled         bool                      `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Provider        string                    `yaml:"provider,omitempty" json:"provider,omitempty"`
	Plugin          string                    `yaml:"plugin,omitempty" json:"plugin,omitempty"`
	DatabasePath    string                    `yaml:"databasePath,omitempty" json:"database_path,omitempty"`
	ASNDatabasePath string                    `yaml:"asnDatabasePath,omitempty" json:"asn_database_path,omitempty"`
	TrustedHeaders  GeoIPTrustedHeadersConfig `yaml:"trustedHeaders,omitempty" json:"trusted_headers,omitempty"`
}

// GeoIPTrustedHeadersConfig maps trusted ingress headers into GeoIP fields.
type GeoIPTrustedHeadersConfig struct {
	Country      []string `yaml:"country,omitempty" json:"country,omitempty"`
	Region       []string `yaml:"region,omitempty" json:"region,omitempty"`
	City         []string `yaml:"city,omitempty" json:"city,omitempty"`
	ASN          []string `yaml:"asn,omitempty" json:"asn,omitempty"`
	Organization []string `yaml:"organization,omitempty" json:"organization,omitempty"`
}

func NormalizeGeoIPProvider(provider string) string {
	provider = strings.ToLower(strings.TrimSpace(provider))
	provider = strings.ReplaceAll(provider, "-", "_")
	if provider == "" {
		return GeoIPProviderTrustedHeaders
	}
	return provider
}

func GeoIPProviderUsesTrustedHeaders(provider string) bool {
	switch NormalizeGeoIPProvider(provider) {
	case GeoIPProviderTrustedHeaders, GeoIPProviderBoth:
		return true
	default:
		return false
	}
}

func GeoIPProviderUsesMaxMind(provider string) bool {
	switch NormalizeGeoIPProvider(provider) {
	case GeoIPProviderMaxMind, GeoIPProviderMMDB, GeoIPProviderBoth:
		return true
	default:
		return false
	}
}

func GeoIPProviderUsesPlugin(provider string) bool {
	switch NormalizeGeoIPProvider(provider) {
	case GeoIPProviderMaxMind, GeoIPProviderMMDB, GeoIPProviderBoth, GeoIPProviderPlugin:
		return true
	default:
		return false
	}
}

func EffectiveGeoIPTrustedHeaders(headers GeoIPTrustedHeadersConfig) GeoIPTrustedHeadersConfig {
	return GeoIPTrustedHeadersConfig{
		Country: effectiveGeoIPHeaderList(headers.Country, []string{
			"CF-IPCountry",
			"CloudFront-Viewer-Country",
			"X-Vercel-IP-Country",
			"X-Geo-Country",
			"X-Country-Code",
		}),
		Region: effectiveGeoIPHeaderList(headers.Region, []string{
			"X-Vercel-IP-Country-Region",
			"X-Geo-Region",
			"X-Region-Code",
		}),
		City: effectiveGeoIPHeaderList(headers.City, []string{
			"X-Vercel-IP-City",
			"X-Geo-City",
			"X-City",
		}),
		ASN: effectiveGeoIPHeaderList(headers.ASN, []string{
			"CF-ASN",
			"X-Vercel-IP-ASN",
			"X-Geo-ASN",
		}),
		Organization: effectiveGeoIPHeaderList(headers.Organization, []string{
			"X-Geo-Organization",
			"X-AS-Organization",
		}),
	}
}

func effectiveGeoIPHeaderList(configured []string, defaults []string) []string {
	cleaned := make([]string, 0, len(configured))
	for _, header := range configured {
		header = strings.TrimSpace(header)
		if header != "" {
			cleaned = append(cleaned, header)
		}
	}
	if len(cleaned) > 0 {
		return cleaned
	}
	return defaults
}
