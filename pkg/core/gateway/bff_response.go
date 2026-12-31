package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"github.com/bhangun/iket/pkg/config"
)

func applyBFFUpstreamHeaders(original *http.Request, upstream *http.Request, route config.RouterConfig) {
	if original == nil || upstream == nil {
		return
	}
	effectiveRoute := graphQLOperationRequestRoute(route, original)
	normalizeForwardedHeaderMap(original, upstream.Header)
	if realm := GetTenantRealm(original); realm != "" && upstream.Header.Get("X-Realm") == "" {
		upstream.Header.Set("X-Realm", realm)
	}
	if !routeTransformsEnabled(original, effectiveRoute, "request_headers") {
		applyRequestHeaderRedactions(upstream.Header, effectiveRoute)
		return
	}
	for key, value := range effectiveRoute.Headers {
		if strings.TrimSpace(key) == "" {
			continue
		}
		upstream.Header.Set(key, resolveTransformTemplate(original, value))
	}
	for key, value := range effectiveRoute.RequestHeaders {
		if strings.TrimSpace(key) == "" {
			continue
		}
		upstream.Header.Set(key, resolveTransformTemplate(original, value))
	}
	for _, key := range effectiveRoute.RemoveRequestHeaders {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		upstream.Header.Del(key)
	}
	applyRequestHeaderRedactions(upstream.Header, effectiveRoute)
}

func applyBFFResponseHeaders(w http.ResponseWriter, r *http.Request, route config.RouterConfig, results map[string]bffStepResult) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Gateway", "Iket")
	w.Header().Set("X-Gateway-Route", route.Path)
	if requestID := GetRequestID(r); requestID != "" {
		w.Header().Set("X-Request-Id", requestID)
	}
	if route.BFF == nil {
		return nil
	}
	for key, value := range route.BFF.ResponseHeaders {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		resolved, err := resolveBFFTemplateStringValue(r, results, value)
		if err != nil {
			return err
		}
		w.Header().Set(key, resolved)
	}
	return nil
}

func bffStepBody(r *http.Request, previous map[string]bffStepResult, step config.BFFStepConfig) ([]byte, string, error) {
	raw := strings.TrimSpace(step.Body)
	if raw == "" {
		return nil, "", nil
	}
	if raw == "{{request_body}}" {
		body, err := bffRequestBodyBytes(r)
		return body, r.Header.Get("Content-Type"), err
	}
	value, err := resolveBFFTemplateValue(r, previous, step.Body)
	if err != nil {
		return nil, "", err
	}
	switch typed := value.(type) {
	case string:
		return []byte(typed), "application/json", nil
	default:
		encoded, err := json.Marshal(typed)
		return encoded, "application/json", err
	}
}

func buildBFFResponsePayload(r *http.Request, route config.RouterConfig, results map[string]bffStepResult) (map[string]interface{}, error) {
	payload := make(map[string]interface{})
	if len(route.BFF.ResponseFields) > 0 {
		for key, template := range route.BFF.ResponseFields {
			key = strings.TrimSpace(key)
			if key == "" {
				continue
			}
			value, err := resolveBFFTemplateValue(r, results, template)
			if err != nil {
				return nil, err
			}
			setNestedJSONField(payload, key, value)
		}
		if route.BFF.IncludeMeta {
			payload["meta"] = bffMetaPayload(route.BFF.Steps, results)
		}
		return payload, nil
	}

	data := make(map[string]interface{}, len(results))
	for _, step := range route.BFF.Steps {
		result := results[step.Name]
		if result.skipped || result.err != nil {
			data[step.Name] = nil
			continue
		}
		if result.jsonBody != nil {
			data[step.Name] = result.jsonBody
		} else {
			data[step.Name] = string(result.body)
		}
	}
	payload["data"] = data
	if route.BFF.IncludeMeta {
		payload["meta"] = bffMetaPayload(route.BFF.Steps, results)
	}
	return payload, nil
}

func bffResponseStatus(r *http.Request, route config.RouterConfig, results map[string]bffStepResult) (int, error) {
	if route.BFF == nil {
		return http.StatusOK, nil
	}
	if route.BFF.PartialResponseStatus > 0 && summarizeBFFResults(route.BFF.Steps, results).partial {
		return route.BFF.PartialResponseStatus, nil
	}
	if strings.TrimSpace(route.BFF.ResponseStatus) == "" {
		return http.StatusOK, nil
	}
	resolvedValue, err := resolveBFFTemplateStringValue(r, results, route.BFF.ResponseStatus)
	if err != nil {
		return 0, err
	}
	resolved := strings.TrimSpace(resolvedValue)
	statusCode, err := strconv.Atoi(resolved)
	if err != nil || statusCode < 200 || statusCode > 599 {
		return 0, fmt.Errorf("bff.responseStatus resolved to invalid HTTP status %q", resolved)
	}
	return statusCode, nil
}

func bffMetaPayload(configuredSteps []config.BFFStepConfig, results map[string]bffStepResult) map[string]interface{} {
	steps := make(map[string]interface{}, len(results))
	summary := summarizeBFFResults(configuredSteps, results)
	for _, configuredStep := range configuredSteps {
		result, ok := results[configuredStep.Name]
		if !ok {
			continue
		}
		dependencies, explicitDependencies, inferredDependencies := bffStepDependencyBreakdown(configuredStep)
		errorMessage := bffStepErrorMessage(configuredStep.Name, result)
		step := map[string]interface{}{
			"status":                result.statusCode,
			"duration_ms":           result.durationMillis,
			"attempts":              result.attempts,
			"cache_hit":             result.cacheHit,
			"cache_stale":           result.cacheStale,
			"coalesced":             result.coalesced,
			"fallback":              result.fallback,
			"skipped":               result.skipped,
			"successful":            result.successful,
			"dependencies":          dependencies,
			"explicit_dependencies": explicitDependencies,
			"inferred_dependencies": inferredDependencies,
		}
		if errorMessage != "" {
			step["error"] = errorMessage
		}
		steps[configuredStep.Name] = step
	}
	return map[string]interface{}{
		"steps":           steps,
		"partial":         summary.partial,
		"degraded":        summary.degraded,
		"total_steps":     summary.totalSteps,
		"completed_steps": summary.completed,
		"completed_count": len(summary.completed),
		"failed_steps":    summary.failedSteps,
		"failed_count":    len(summary.failedSteps),
		"skipped_steps":   summary.skippedSteps,
		"skipped_count":   len(summary.skippedSteps),
		"errors":          summary.errors,
	}
}

func summarizeBFFResults(configuredSteps []config.BFFStepConfig, results map[string]bffStepResult) bffResultsSummary {
	summary := bffResultsSummary{
		completed:    make([]string, 0),
		failedSteps:  make([]string, 0),
		skippedSteps: make([]string, 0),
		errors:       make(map[string]string),
	}
	names := make([]string, 0, len(results))
	if len(configuredSteps) > 0 {
		summary.totalSteps = len(configuredSteps)
		for _, step := range configuredSteps {
			if _, ok := results[step.Name]; ok {
				names = append(names, step.Name)
			}
		}
	} else {
		summary.totalSteps = len(results)
		for name := range results {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	for _, name := range names {
		result := results[name]
		failed := false
		if errorMessage := bffStepErrorMessage(name, result); errorMessage != "" {
			failed = true
			summary.failedSteps = append(summary.failedSteps, name)
			summary.errors[name] = errorMessage
		}
		if result.skipped {
			summary.skippedSteps = append(summary.skippedSteps, name)
			continue
		}
		if !failed {
			summary.completed = append(summary.completed, name)
		}
	}
	summary.partial = len(summary.failedSteps) > 0
	summary.degraded = summary.partial || len(summary.skippedSteps) > 0
	return summary
}

func bffErrorSummary(summary bffResultsSummary) string {
	if len(summary.failedSteps) == 0 {
		return ""
	}
	parts := make([]string, 0, len(summary.failedSteps))
	for _, step := range summary.failedSteps {
		parts = append(parts, step+": "+summary.errors[step])
	}
	return strings.Join(parts, "; ")
}

func bffStepErrorMessage(stepName string, result bffStepResult) string {
	if result.err != nil {
		return result.err.Error()
	}
	if result.statusCode > 0 && !result.successful {
		stepName = strings.TrimSpace(stepName)
		if stepName == "" {
			stepName = strings.TrimSpace(result.name)
		}
		if stepName != "" {
			return fmt.Sprintf("BFF upstream %s returned status %d", stepName, result.statusCode)
		}
		return fmt.Sprintf("BFF upstream returned status %d", result.statusCode)
	}
	return ""
}
