package config

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/bhangun/iket/pkg/core/errors"
)

var corsHeaderTokenPattern = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func validateSecurityCORS(security SecurityConfig) error {
	if err := validateSecurityCORSConfig("security.managementCORS", security.ManagementCORS, []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}); err != nil {
		return err
	}
	return validateSecurityCORSConfig("security.enrollmentCORS", security.EnrollmentCORS, []string{"POST"})
}

func validateSecurityCORSConfig(field string, cors *CORSConfig, endpointMethods []string) error {
	if cors == nil {
		return nil
	}
	for _, rawOrigin := range cors.AllowedOrigins {
		origin := strings.TrimSpace(rawOrigin)
		parsed, err := url.Parse(origin)
		if origin == "" || strings.Contains(origin, "*") || err != nil || parsed == nil ||
			(parsed.Scheme != "https" && parsed.Scheme != "http") ||
			parsed.Host == "" || parsed.User != nil || parsed.Path != "" ||
			parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" ||
			origin != parsed.Scheme+"://"+parsed.Host {
			return errors.NewValidationError(field+".allowedOrigins", "origins must be exact http(s) origins without paths, credentials, wildcards, query strings, or fragments")
		}
	}
	for _, rawMethod := range cors.AllowedMethods {
		method := strings.ToUpper(strings.TrimSpace(rawMethod))
		if method == "" || !containsCORSValue(endpointMethods, method) {
			return errors.NewValidationError(field+".allowedMethods", "methods must be a subset of the endpoint's supported methods")
		}
	}
	for _, rawHeader := range append(append([]string(nil), cors.AllowedHeaders...), cors.ExposedHeaders...) {
		header := strings.TrimSpace(rawHeader)
		if header == "" || header == "*" || !corsHeaderTokenPattern.MatchString(header) {
			return errors.NewValidationError(field, "allowed and exposed headers must be explicit valid HTTP header names")
		}
	}
	if cors.MaxAge < 0 || cors.MaxAge > 86400 {
		return errors.NewValidationError(field+".maxAge", "maxAge must be between 0 and 86400 seconds")
	}
	return nil
}

func containsCORSValue(values []string, target string) bool {
	for _, value := range values {
		if strings.EqualFold(value, target) {
			return true
		}
	}
	return false
}
