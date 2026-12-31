package api

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bhangun/iket/pkg/core/gateway"
)

func parseGatewayPolicyHitModeQuery(r *http.Request) (string, error) {
	mode := gateway.NormalizePolicyHitMode(r.URL.Query().Get("mode"))
	switch mode {
	case gateway.PolicyHitModeAll, gateway.PolicyHitModeEnforced, gateway.PolicyHitModeAudit:
		return mode, nil
	default:
		return "", managedValidationError("mode must be all, enforced, or audit", nil)
	}
}

func parseGatewayPolicyHitOptionsQuery(r *http.Request) (gateway.PolicyHitOptions, error) {
	mode, err := parseGatewayPolicyHitModeQuery(r)
	if err != nil {
		return gateway.PolicyHitOptions{}, err
	}
	routePath := strings.TrimSpace(r.URL.Query().Get("route_path"))
	if routePath == "" {
		routePath = strings.TrimSpace(r.URL.Query().Get("path"))
	}
	return gateway.PolicyHitOptions{
		Mode:        mode,
		ServiceName: strings.TrimSpace(r.URL.Query().Get("service_name")),
		RoutePath:   routePath,
		Reason:      strings.TrimSpace(r.URL.Query().Get("reason")),
		MinCount:    parsePositiveIntQuery(r, "min_count", 1),
	}, nil
}

func parseGatewayPolicyAlertQuery(r *http.Request) (time.Duration, string, int, bool) {
	window, windowSource, minCount := parseGatewayAlertQuery(r, 5*time.Minute, "5m", 3)
	includeAudit := parseBoolQuery(r, "include_audit", false)
	return window, windowSource, minCount, includeAudit
}

func parseGatewayLimitAlertQuery(r *http.Request) (time.Duration, string, int) {
	return parseGatewayAlertQuery(r, 5*time.Minute, "5m", 3)
}

func parseGatewayAlertQuery(r *http.Request, defaultWindow time.Duration, defaultWindowSource string, defaultMinCount int) (time.Duration, string, int) {
	window, windowSource := parseGatewayWindowQuery(r, defaultWindow, defaultWindowSource)
	minCount := parsePositiveIntQuery(r, "min_count", defaultMinCount)
	return window, windowSource, minCount
}

func parseGatewayWindowQuery(r *http.Request, defaultWindow time.Duration, defaultWindowSource string) (time.Duration, string) {
	return parseDurationQuery(r, "window", defaultWindow, defaultWindowSource)
}

func parseDurationQuery(r *http.Request, key string, defaultDuration time.Duration, defaultDurationSource string) (time.Duration, string) {
	if raw := strings.TrimSpace(r.URL.Query().Get(key)); raw != "" {
		if parsed, err := time.ParseDuration(raw); err == nil && parsed > 0 {
			return parsed, raw
		}
	}
	return defaultDuration, defaultDurationSource
}

func parsePositiveIntQuery(r *http.Request, key string, fallback int) int {
	if raw := strings.TrimSpace(r.URL.Query().Get(key)); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			return parsed
		}
	}
	return fallback
}

func parseBoolQuery(r *http.Request, key string, fallback bool) bool {
	raw := strings.TrimSpace(r.URL.Query().Get(key))
	if raw == "" {
		return fallback
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return fallback
	}
	return parsed
}
