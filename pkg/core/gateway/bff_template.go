package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

func resolveBFFTemplateValue(r *http.Request, results map[string]bffStepResult, value string) (interface{}, error) {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "json:") {
		resolvedValue, err := resolveBFFTemplateStringValue(r, results, value)
		if err != nil {
			return nil, err
		}
		resolved := strings.TrimSpace(strings.TrimPrefix(resolvedValue, "json:"))
		if resolved == "" {
			return nil, fmt.Errorf("json: bff response values must contain valid JSON")
		}
		var parsed interface{}
		if err := json.Unmarshal([]byte(resolved), &parsed); err != nil {
			return nil, fmt.Errorf("json: bff response values must contain valid JSON")
		}
		return parsed, nil
	}
	matches := transformTemplateRe.FindAllStringSubmatch(value, -1)
	if len(matches) == 1 && strings.TrimSpace(matches[0][0]) == trimmed {
		token := strings.TrimSpace(matches[0][1])
		resolved, ok, err := bffTemplateTokenValue(r, results, token)
		if err != nil {
			return nil, err
		}
		if !ok {
			return "", nil
		}
		return resolved, nil
	}
	return resolveBFFTemplateStringValue(r, results, value)
}

func resolveBFFTemplateString(r *http.Request, results map[string]bffStepResult, value string) string {
	resolved, _ := resolveBFFTemplateStringValue(r, results, value)
	return resolved
}

func resolveBFFTemplateStringValue(r *http.Request, results map[string]bffStepResult, value string) (string, error) {
	if !strings.Contains(value, "{{") {
		return value, nil
	}
	var resolveErr error
	resolved := transformTemplateRe.ReplaceAllStringFunc(value, func(match string) string {
		if resolveErr != nil {
			return ""
		}
		sub := transformTemplateRe.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		token := strings.TrimSpace(sub[1])
		resolved, ok, err := bffTemplateTokenValue(r, results, token)
		if err != nil {
			resolveErr = err
			return ""
		}
		if !ok || resolved == nil {
			return ""
		}
		return bffTemplateString(resolved)
	})
	if resolveErr != nil {
		return "", resolveErr
	}
	return resolved, nil
}

func bffTemplateTokenValue(r *http.Request, results map[string]bffStepResult, token string) (interface{}, bool, error) {
	lookup, filters := bffTemplateFilters(token)
	resolved, ok := bffTemplateRawTokenValue(r, results, lookup)
	for _, filter := range filters {
		switch filter.name {
		case "default":
			if bffTemplateDefaultApplies(resolved, ok) {
				resolved = parseBFFTemplateDefaultValue(filter.value)
				ok = true
			}
		case "required":
			if bffTemplateRequiredApplies(resolved, ok) {
				return nil, false, bffTemplateRequiredError(filter.value)
			}
		case "join":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateJoin(resolved, filter.value)
			ok = true
		case "len", "length":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateLength(resolved)
			ok = true
		case "first":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateFirst(resolved)
			ok = true
		case "last":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateLast(resolved)
			ok = true
		case "compact":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateCompact(resolved)
			ok = true
		case "unique":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateUnique(resolved)
			ok = true
		case "lower":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateStringFilter(resolved, strings.ToLower)
			ok = true
		case "replace":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateReplace(resolved, filter.value)
			ok = true
		case "trim":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateStringFilter(resolved, strings.TrimSpace)
			ok = true
		case "upper":
			if !ok {
				return resolved, ok, nil
			}
			resolved = bffTemplateStringFilter(resolved, strings.ToUpper)
			ok = true
		case "json":
			if !ok {
				return resolved, ok, nil
			}
			encoded, err := json.Marshal(resolved)
			if err != nil {
				return "", false, err
			}
			resolved = string(encoded)
			ok = true
		case "urlpath":
			if !ok {
				return resolved, ok, nil
			}
			resolved = url.PathEscape(bffTemplateString(resolved))
			ok = true
		case "urlquery":
			if !ok {
				return resolved, ok, nil
			}
			resolved = url.QueryEscape(bffTemplateString(resolved))
			ok = true
		}
	}
	return resolved, ok, nil
}

func bffTemplateRawTokenValue(r *http.Request, results map[string]bffStepResult, token string) (interface{}, bool) {
	switch {
	case token == "request_body":
		body, err := bffRequestBodyBytes(r)
		if err != nil {
			return "", false
		}
		return string(body), true
	case strings.HasPrefix(token, "request.json."):
		return bffRequestJSONPathValue(r, strings.TrimPrefix(token, "request.json."))
	case strings.HasPrefix(token, "bff."):
		return bffSummaryTokenValue(results, strings.TrimPrefix(token, "bff."))
	case strings.HasPrefix(token, "step."):
		return bffStepTokenValue(results, strings.TrimPrefix(token, "step."))
	default:
		return resolveTransformTemplate(r, "{{"+token+"}}"), true
	}
}

type bffTemplateFilter struct {
	name  string
	value string
}

func bffTemplateFilters(token string) (string, []bffTemplateFilter) {
	parts := strings.Split(token, "|")
	if len(parts) == 1 {
		return strings.TrimSpace(token), nil
	}
	lookup := strings.TrimSpace(parts[0])
	filters := make([]bffTemplateFilter, 0, len(parts)-1)
	for _, rawFilter := range parts[1:] {
		rawFilter = strings.TrimSpace(rawFilter)
		name, value, hasValue := strings.Cut(rawFilter, ":")
		name = strings.ToLower(strings.TrimSpace(name))
		switch name {
		case "default":
			if !hasValue {
				continue
			}
			filters = append(filters, bffTemplateFilter{name: name, value: value})
		case "required":
			if hasValue {
				filters = append(filters, bffTemplateFilter{name: name, value: value})
			} else {
				filters = append(filters, bffTemplateFilter{name: name})
			}
		case "join":
			if !hasValue {
				continue
			}
			filters = append(filters, bffTemplateFilter{name: name, value: value})
		case "len", "length":
			filters = append(filters, bffTemplateFilter{name: name})
		case "replace":
			if !hasValue {
				continue
			}
			filters = append(filters, bffTemplateFilter{name: name, value: value})
		case "compact", "first", "json", "last", "lower", "trim", "unique", "upper", "urlpath", "urlquery":
			filters = append(filters, bffTemplateFilter{name: name})
		default:
			continue
		}
	}
	return lookup, filters
}

func bffTemplateRequiredError(message string) error {
	message = strings.TrimSpace(message)
	if message == "" {
		return fmt.Errorf("required BFF template value is missing")
	}
	return fmt.Errorf("required BFF template value is missing: %s", message)
}

func bffTemplateJoin(value interface{}, separator string) string {
	switch typed := value.(type) {
	case []interface{}:
		parts := make([]string, 0, len(typed))
		for _, item := range typed {
			parts = append(parts, bffTemplateString(item))
		}
		return strings.Join(parts, separator)
	case []string:
		return strings.Join(typed, separator)
	default:
		return bffTemplateString(value)
	}
}

func bffTemplateStringFilter(value interface{}, transform func(string) string) interface{} {
	switch typed := value.(type) {
	case []interface{}:
		items := make([]interface{}, 0, len(typed))
		for _, item := range typed {
			items = append(items, transform(bffTemplateString(item)))
		}
		return items
	case []string:
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			items = append(items, transform(item))
		}
		return items
	default:
		return transform(bffTemplateString(value))
	}
}

func bffTemplateReplace(value interface{}, raw string) interface{} {
	oldValue, newValue, ok := strings.Cut(raw, ",")
	if !ok {
		return value
	}
	return bffTemplateStringFilter(value, func(item string) string {
		return strings.ReplaceAll(item, oldValue, newValue)
	})
}

func bffTemplateFirst(value interface{}) interface{} {
	switch typed := value.(type) {
	case []interface{}:
		if len(typed) == 0 {
			return nil
		}
		return typed[0]
	case []string:
		if len(typed) == 0 {
			return nil
		}
		return typed[0]
	default:
		return value
	}
}

func bffTemplateLast(value interface{}) interface{} {
	switch typed := value.(type) {
	case []interface{}:
		if len(typed) == 0 {
			return nil
		}
		return typed[len(typed)-1]
	case []string:
		if len(typed) == 0 {
			return nil
		}
		return typed[len(typed)-1]
	default:
		return value
	}
}

func bffTemplateCompact(value interface{}) interface{} {
	switch typed := value.(type) {
	case []interface{}:
		items := make([]interface{}, 0, len(typed))
		for _, item := range typed {
			if bffTemplateEmptyValue(item) {
				continue
			}
			items = append(items, item)
		}
		return items
	case []string:
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			if strings.TrimSpace(item) == "" {
				continue
			}
			items = append(items, item)
		}
		return items
	default:
		return value
	}
}

func bffTemplateUnique(value interface{}) interface{} {
	switch typed := value.(type) {
	case []interface{}:
		seen := make(map[string]struct{}, len(typed))
		items := make([]interface{}, 0, len(typed))
		for _, item := range typed {
			key := bffTemplateString(item)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			items = append(items, item)
		}
		return items
	case []string:
		seen := make(map[string]struct{}, len(typed))
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			items = append(items, item)
		}
		return items
	default:
		return value
	}
}

func bffTemplateEmptyValue(value interface{}) bool {
	if value == nil {
		return true
	}
	if typed, ok := value.(string); ok {
		return strings.TrimSpace(typed) == ""
	}
	return false
}

func bffTemplateLength(value interface{}) int {
	switch typed := value.(type) {
	case []interface{}:
		return len(typed)
	case []string:
		return len(typed)
	case map[string]interface{}:
		return len(typed)
	case string:
		return len(typed)
	default:
		return 0
	}
}

func parseBFFTemplateDefaultValue(value string) interface{} {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var parsed interface{}
	if err := json.Unmarshal([]byte(value), &parsed); err == nil {
		return parsed
	}
	return value
}

func bffTemplateDefaultApplies(value interface{}, ok bool) bool {
	if !ok || value == nil {
		return true
	}
	if typed, ok := value.(string); ok {
		return typed == ""
	}
	return false
}

func bffTemplateRequiredApplies(value interface{}, ok bool) bool {
	if bffTemplateDefaultApplies(value, ok) {
		return true
	}
	switch typed := value.(type) {
	case []interface{}:
		return len(typed) == 0
	case []string:
		return len(typed) == 0
	default:
		return false
	}
}

func bffSummaryTokenValue(results map[string]bffStepResult, token string) (interface{}, bool) {
	if results == nil {
		return nil, false
	}
	summary := summarizeBFFResults(nil, results)
	switch strings.TrimSpace(token) {
	case "partial":
		return summary.partial, true
	case "degraded":
		return summary.degraded, true
	case "total_steps":
		return summary.totalSteps, true
	case "completed_steps":
		return summary.completed, true
	case "completed_count":
		return len(summary.completed), true
	case "failed_steps":
		return summary.failedSteps, true
	case "skipped_steps":
		return summary.skippedSteps, true
	case "errors":
		return summary.errors, true
	case "error_summary":
		return bffErrorSummary(summary), true
	case "failed_count":
		return len(summary.failedSteps), true
	case "skipped_count":
		return len(summary.skippedSteps), true
	default:
		return nil, false
	}
}

func bffStepTokenValue(results map[string]bffStepResult, token string) (interface{}, bool) {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) != 2 || results == nil {
		return nil, false
	}
	result, ok := results[parts[0]]
	if !ok {
		return nil, false
	}
	switch {
	case parts[1] == "body":
		return string(result.body), true
	case parts[1] == "status":
		return result.statusCode, true
	case parts[1] == "attempts":
		return result.attempts, true
	case parts[1] == "cache_hit":
		return result.cacheHit, true
	case parts[1] == "cache_stale":
		return result.cacheStale, true
	case parts[1] == "coalesced":
		return result.coalesced, true
	case parts[1] == "fallback":
		return result.fallback, true
	case parts[1] == "skipped":
		return result.skipped, true
	case parts[1] == "ok":
		return !result.skipped && result.err == nil && result.successful, true
	case parts[1] == "error":
		return bffStepErrorMessage(result.name, result), true
	case strings.HasPrefix(parts[1], "header."):
		return result.header.Get(strings.TrimPrefix(parts[1], "header.")), true
	case strings.HasPrefix(parts[1], "json."):
		return bffJSONPathValue(result.jsonBody, strings.TrimPrefix(parts[1], "json."))
	default:
		return nil, false
	}
}
