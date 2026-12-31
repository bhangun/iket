package config

import (
	"net/url"
	"strings"
	"time"
	"github.com/bhangun/iket/pkg/core/errors"
)

func validateSecurityAuthentication(cfg *Config) error {
	if err := validateSecurityCORS(cfg.Security); err != nil {
		return err
	}
	if cfg.Security.Jwt.Introspection.Enabled {
		ic := cfg.Security.Jwt.Introspection
		if !cfg.Security.Jwt.NumouAccessTokens {
			return errors.NewValidationError("security.jwt.introspection", "online introspection requires Numou access-token validation")
		}
		u, err := url.Parse(strings.TrimSpace(ic.URL))
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return errors.NewValidationError("security.jwt.introspection.url", "a valid HTTPS introspection URL is required")
		}
		tokenURL, tokenErr := url.Parse(strings.TrimSpace(ic.TokenURL))
		if tokenErr != nil || tokenURL.Scheme != "https" || tokenURL.Host == "" || tokenURL.User != nil || !strings.EqualFold(tokenURL.Host, u.Host) {
			return errors.NewValidationError("security.jwt.introspection.tokenUrl", "a valid HTTPS token URL on the same trusted Identity host is required")
		}
		if strings.TrimSpace(ic.ClientID) == "" || strings.TrimSpace(ic.ClientSecretFile) == "" {
			return errors.NewValidationError("security.jwt.introspection", "dedicated workload clientId and clientSecretFile are required")
		}
		if strings.TrimSpace(ic.WorkloadScope) != "oauth-introspect" {
			return errors.NewValidationError("security.jwt.introspection.workloadScope", "workload scope must be exactly oauth-introspect")
		}
		if strings.TrimSpace(ic.CAFile) == "" || strings.TrimSpace(ic.ClientCertFile) == "" || strings.TrimSpace(ic.ClientKeyFile) == "" {
			return errors.NewValidationError("security.jwt.introspection", "CA, client certificate and client key files are required for mTLS")
		}
		for field, raw := range map[string]string{"timeout": ic.Timeout, "positiveCacheTTL": ic.PositiveCacheTTL, "negativeCacheTTL": ic.NegativeCacheTTL} {
			if strings.TrimSpace(raw) == "" { return errors.NewValidationError("security.jwt.introspection."+field, "duration is required") }
			d, parseErr := time.ParseDuration(raw)
			if parseErr != nil || d <= 0 || (field == "timeout" && d > 10*time.Second) { return errors.NewValidationError("security.jwt.introspection."+field, "duration must be positive; timeout must not exceed 10s") }
		}
		positive, _ := time.ParseDuration(ic.PositiveCacheTTL)
		negative, _ := time.ParseDuration(ic.NegativeCacheTTL)
		if positive > 5*time.Second || negative > time.Second {
			return errors.NewValidationError("security.jwt.introspection", "positive cache TTL must be <= 5s and negative cache TTL <= 1s")
		}
		if ic.CacheMaxEntries < 1 || ic.CacheMaxEntries > 100000 {
			return errors.NewValidationError("security.jwt.introspection.cacheMaxEntries", "cache max entries must be between 1 and 100000")
		}
	}
	if cfg.Security.Jwt.NumouAccessTokens {
		if !cfg.Security.Jwt.Enabled {
			return errors.NewValidationError("security.jwt.enabled", "JWT must be enabled for Numou access tokens")
		}
		jwtCfg := cfg.Security.Jwt
		hasJWKS := strings.TrimSpace(jwtCfg.JWKSURL) != ""
		hasStaticKey := strings.TrimSpace(jwtCfg.PublicKeyFile) != ""
		if hasJWKS == hasStaticKey {
			return errors.NewValidationError("security.jwt", "configure exactly one of publicKeyFile or jwksUrl for Numou access tokens")
		}
		if strings.TrimSpace(jwtCfg.Issuer) == "" || strings.TrimSpace(jwtCfg.Audience) == "" {
			return errors.NewValidationError("security.jwt.issuer/audience", "issuer and audience are required for Numou access tokens")
		}
		if hasJWKS {
			issuerURL, issuerErr := url.Parse(strings.TrimSpace(jwtCfg.Issuer))
			jwksURL, jwksErr := url.Parse(strings.TrimSpace(jwtCfg.JWKSURL))
			if issuerErr != nil || issuerURL.Scheme != "https" || issuerURL.Host == "" ||
				jwksErr != nil || jwksURL.Scheme != "https" || jwksURL.Host == "" ||
				jwksURL.User != nil || jwksURL.Fragment != "" || !strings.EqualFold(issuerURL.Host, jwksURL.Host) {
				return errors.NewValidationError("security.jwt.jwksUrl", "JWKS URL must be HTTPS on the configured Identity issuer host")
			}
			cacheTTL, cacheErr := time.ParseDuration(jwtCfg.JWKSCacheTTL)
			staleTTL, staleErr := time.ParseDuration(jwtCfg.JWKSStaleTTL)
			refreshTimeout, timeoutErr := time.ParseDuration(jwtCfg.JWKSRefreshTimeout)
			if cacheErr != nil || cacheTTL < 30*time.Second || cacheTTL > time.Hour {
				return errors.NewValidationError("security.jwt.jwksCacheTTL", "JWKS cache TTL must be between 30s and 1h")
			}
			if staleErr != nil || staleTTL < cacheTTL || staleTTL > time.Hour {
				return errors.NewValidationError("security.jwt.jwksStaleTTL", "JWKS stale TTL must be at least the cache TTL and no more than 1h")
			}
			if timeoutErr != nil || refreshTimeout <= 0 || refreshTimeout > 10*time.Second {
				return errors.NewValidationError("security.jwt.jwksRefreshTimeout", "JWKS refresh timeout must be positive and no more than 10s")
			}
			if jwtCfg.JWKSMaxKeys < 1 || jwtCfg.JWKSMaxKeys > 32 {
				return errors.NewValidationError("security.jwt.jwksMaxKeys", "JWKS max keys must be between 1 and 32")
			}
		}
		if len(cfg.Security.Jwt.Algorithms) != 1 || cfg.Security.Jwt.Algorithms[0] != "RS256" {
			return errors.NewValidationError("security.jwt.algorithms", "Numou access tokens require RS256 only")
		}
	}
	if cfg.Security.TLS.Enabled {
		if cfg.Security.TLS.CertFile == "" {
			return errors.NewValidationError("security.tls.certFile", "certificate file is required when TLS is enabled")
		}
		if cfg.Security.TLS.KeyFile == "" {
			return errors.NewValidationError("security.tls.keyFile", "private key file is required when TLS is enabled")
		}
		if cfg.Security.TLS.Port < 0 || cfg.Security.TLS.Port > 65535 {
			return errors.NewValidationError("security.tls.port", "TLS port must be between 0 and 65535")
		}
		if cfg.Security.TLS.HTTP3Port < 0 || cfg.Security.TLS.HTTP3Port > 65535 {
			return errors.NewValidationError("security.tls.http3Port", "HTTP/3 port must be between 0 and 65535")
		}
		if cfg.Security.TLS.EnrollmentPort < 0 || cfg.Security.TLS.EnrollmentPort > 65535 {
			return errors.NewValidationError("security.tls.enrollmentPort", "enrollment TLS port must be between 0 and 65535")
		}
		if cfg.Security.TLS.EnrollmentMaxActive < 0 {
			return errors.NewValidationError("security.tls.enrollmentMaxActive", "enrollment max active must be zero or greater")
		}
	}
	if cfg.Security.TLS.HTTP3Enabled && !cfg.Security.TLS.Enabled {
		return errors.NewValidationError("security.tls.http3Enabled", "HTTP/3 requires TLS to be enabled")
	}

	if cfg.Security.EnableBasicAuth {
		if len(cfg.Security.BasicAuthUsers) == 0 {
			return errors.NewValidationError("security.basicAuthUsers", "at least one user is required when basic auth is enabled")
		}
	}

	// Validate clients map if present
	if cfg.Security.Clients != nil {
		if len(cfg.Security.Clients) == 0 {
			return errors.NewValidationError("security.clients", "at least one client must be configured if clients map is present")
		}
		for k, v := range cfg.Security.Clients {
			if k == "" || v == "" {
				return errors.NewValidationError("security.clients", "client ID and secret must not be empty")
			}
		}
	}
	return nil
}
