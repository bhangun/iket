package api

import (
	"fmt"
	"net/url"
	"strings"
)

func normalizeEnrollmentMetadataURL(label, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return "", fmt.Errorf("%s is invalid: %w", label, err)
	}
	if parsed.Scheme == "" {
		return "", fmt.Errorf("%s must include scheme and host", label)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("%s scheme must be http or https", label)
	}
	if parsed.Host == "" {
		return "", fmt.Errorf("%s must include scheme and host", label)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%s must not include user info", label)
	}
	if parsed.Fragment != "" {
		return "", fmt.Errorf("%s must not include a fragment", label)
	}
	parsed.Scheme = scheme
	return parsed.String(), nil
}
