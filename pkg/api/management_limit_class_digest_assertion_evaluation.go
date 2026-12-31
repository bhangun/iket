package api

import (
	"reflect"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/bhangun/iket/pkg/config"
)

func parseLimitClassDigestExpectedValue(raw string) interface{} {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var decoded interface{}
	if err := json.Unmarshal([]byte(trimmed), &decoded); err == nil {
		return decoded
	}
	return raw
}

func evaluateLimitClassDigestAssertionRule(rule string, actual interface{}) (interface{}, interface{}, bool) {
	switch {
	case rule == "exists":
		return "exists", actual, limitClassDigestAssertionValueExists(actual)
	case strings.HasPrefix(rule, "contains:"):
		expected := parseLimitClassDigestExpectedValue(strings.TrimPrefix(rule, "contains:"))
		return expected, actual, limitClassDigestAssertionContains(actual, expected)
	case strings.HasPrefix(rule, "not_contains:"):
		expected := parseLimitClassDigestExpectedValue(strings.TrimPrefix(rule, "not_contains:"))
		return expected, actual, !limitClassDigestAssertionContains(actual, expected)
	case strings.HasPrefix(rule, "regex:"):
		pattern := strings.TrimSpace(strings.TrimPrefix(rule, "regex:"))
		matcher, err := regexp.Compile(pattern)
		if err != nil {
			return pattern, actual, false
		}
		value, ok := actual.(string)
		return pattern, actual, ok && matcher.MatchString(value)
	case strings.HasPrefix(rule, "lte:"):
		expected := parseLimitClassDigestExpectedValue(strings.TrimPrefix(rule, "lte:"))
		expectedNumber, ok1 := toFloat64(expected)
		actualNumber, ok2 := toFloat64(actual)
		return expected, actual, ok1 && ok2 && actualNumber <= expectedNumber
	case strings.HasPrefix(rule, "gte:"):
		expected := parseLimitClassDigestExpectedValue(strings.TrimPrefix(rule, "gte:"))
		expectedNumber, ok1 := toFloat64(expected)
		actualNumber, ok2 := toFloat64(actual)
		return expected, actual, ok1 && ok2 && actualNumber >= expectedNumber
	default:
		return rule, actual, false
	}
}

func evaluateLimitClassDigestAssertionGroup(group config.LimitClassDigestAssertionGroup, actual interface{}) limitClassDigestAssertionGroupResult {
	operator := strings.ToLower(strings.TrimSpace(group.Operator))
	switch operator {
	case "allof":
		for _, rule := range group.Rules {
			if _, _, passed := evaluateLimitClassDigestAssertionRule(strings.TrimSpace(rule), actual); !passed {
				return limitClassDigestAssertionGroupResult{
					Expected: formatLimitClassDigestAssertionGroup(group),
					Actual:   actual,
					Passed:   false,
				}
			}
		}
		for _, nested := range group.Groups {
			if result := evaluateLimitClassDigestAssertionGroup(nested, actual); !result.Passed {
				return limitClassDigestAssertionGroupResult{
					Expected: formatLimitClassDigestAssertionGroup(group),
					Actual:   actual,
					Passed:   false,
				}
			}
		}
		return limitClassDigestAssertionGroupResult{Expected: formatLimitClassDigestAssertionGroup(group), Actual: actual, Passed: true}
	case "anyof":
		for _, rule := range group.Rules {
			if _, _, passed := evaluateLimitClassDigestAssertionRule(strings.TrimSpace(rule), actual); passed {
				return limitClassDigestAssertionGroupResult{Expected: formatLimitClassDigestAssertionGroup(group), Actual: actual, Passed: true}
			}
		}
		for _, nested := range group.Groups {
			if result := evaluateLimitClassDigestAssertionGroup(nested, actual); result.Passed {
				return limitClassDigestAssertionGroupResult{Expected: formatLimitClassDigestAssertionGroup(group), Actual: actual, Passed: true}
			}
		}
		return limitClassDigestAssertionGroupResult{
			Expected: formatLimitClassDigestAssertionGroup(group),
			Actual:   actual,
			Passed:   false,
		}
	case "noneof":
		for _, rule := range group.Rules {
			if _, _, passed := evaluateLimitClassDigestAssertionRule(strings.TrimSpace(rule), actual); passed {
				return limitClassDigestAssertionGroupResult{
					Expected: formatLimitClassDigestAssertionGroup(group),
					Actual:   actual,
					Passed:   false,
				}
			}
		}
		for _, nested := range group.Groups {
			if result := evaluateLimitClassDigestAssertionGroup(nested, actual); result.Passed {
				return limitClassDigestAssertionGroupResult{
					Expected: formatLimitClassDigestAssertionGroup(group),
					Actual:   actual,
					Passed:   false,
				}
			}
		}
		return limitClassDigestAssertionGroupResult{
			Expected: formatLimitClassDigestAssertionGroup(group),
			Actual:   actual,
			Passed:   true,
		}
	default:
		return limitClassDigestAssertionGroupResult{
			Expected: formatLimitClassDigestAssertionGroup(group),
			Actual:   actual,
			Passed:   false,
		}
	}
}

func formatLimitClassDigestAssertionGroup(group config.LimitClassDigestAssertionGroup) string {
	operator := strings.TrimSpace(group.Operator)
	if operator == "" {
		operator = "group"
	}
	parts := make([]string, 0, len(group.Rules)+len(group.Groups))
	parts = append(parts, group.Rules...)
	for _, nested := range group.Groups {
		parts = append(parts, formatLimitClassDigestAssertionGroup(nested))
	}
	return operator + "(" + strings.Join(parts, ",") + ")"
}

func limitClassDigestAssertionValueExists(actual interface{}) bool {
	if actual == nil {
		return false
	}
	switch value := actual.(type) {
	case string:
		return strings.TrimSpace(value) != ""
	case []interface{}:
		return len(value) > 0
	case []string:
		return len(value) > 0
	case map[string]interface{}:
		return len(value) > 0
	case map[string]string:
		return len(value) > 0
	default:
		return true
	}
}

func limitClassDigestAssertionContains(actual interface{}, expected interface{}) bool {
	switch value := actual.(type) {
	case string:
		expectedString, _ := expected.(string)
		return strings.Contains(value, expectedString)
	case []interface{}:
		for _, item := range value {
			if reflect.DeepEqual(item, expected) {
				return true
			}
		}
	case []string:
		expectedString, _ := expected.(string)
		for _, item := range value {
			if item == expectedString {
				return true
			}
		}
	}
	return false
}

func toFloat64(value interface{}) (float64, bool) {
	switch v := value.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case int32:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}
