package main

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

var simulateRouteVarRe = regexp.MustCompile(`\{([^}:]+)(:[^}]+)?\}`)

func formatVars(vars map[string]string) string {
	keys := make([]string, 0, len(vars))
	for key := range vars {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%q", key, vars[key]))
	}
	return strings.Join(parts, ", ")
}

func sortedInterfaceMapKeys(values map[string]interface{}) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func parseSimulateHeaders(values []string) (http.Header, error) {
	headers := make(http.Header)
	for _, raw := range values {
		parts := strings.SplitN(raw, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid header %q: expected Name:Value", raw)
		}
		name := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if name == "" {
			return nil, fmt.Errorf("invalid header %q: header name is required", raw)
		}
		headers.Add(name, value)
	}
	return headers, nil
}

func cloneHeaderMap(headers http.Header) map[string][]string {
	if len(headers) == 0 {
		return nil
	}
	cloned := make(map[string][]string, len(headers))
	for key, values := range headers {
		cloned[key] = append([]string(nil), values...)
	}
	return cloned
}

func formatSimulationHeaders(headers map[string][]string) string {
	pairs := make([]string, 0, len(headers))
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		pairs = append(pairs, key+"="+strings.Join(headers[key], ","))
	}
	return strings.Join(pairs, "; ")
}

func simulateRouteSpecificityScore(route simulateRouteDecision) int {
	score := len(route.RoutePath)
	score += strings.Count(route.RoutePath, "/") * 10
	score -= len(simulateRouteVarRe.FindAllStringSubmatch(route.RoutePath, -1)) * 5
	if strings.Contains(route.RoutePath, "{rest:.*}") {
		score -= 50
	}
	if strings.HasSuffix(route.RoutePath, "/*") || route.RoutePath == "/*" {
		score -= 50
	}
	if !route.Enabled {
		score -= 1000
	}
	return score
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
