package api

import (
	"reflect"
	"github.com/bhangun/iket/pkg/config"
)

func explainLimitClassDigestTargetFields(cfg *config.Config, webhookName string, profileName string, bundleNames []string, fields []string) (limitClassDigestProfileExplanationBundle, bool) {
	inspection, ok := inspectLimitClassDigestTarget(cfg, webhookName, profileName)
	if !ok {
		return limitClassDigestProfileExplanationBundle{}, false
	}
	explanations := make(map[string]limitClassDigestProfileExplanation, len(fields))
	for _, field := range fields {
		explanation, ok := explainLimitClassDigestTargetField(cfg, webhookName, profileName, field)
		if !ok {
			return limitClassDigestProfileExplanationBundle{}, false
		}
		explanations[field] = explanation
	}
	return limitClassDigestProfileExplanationBundle{
		Inspection:   inspection,
		Bundles:      append([]string(nil), bundleNames...),
		Fields:       append([]string(nil), fields...),
		Explanations: explanations,
	}, true
}

func explainLimitClassDigestTargetFieldBundleDiff(cfg *config.Config, fromWebhook string, fromProfile string, toWebhook string, toProfile string, fromRole string, toRole string, diffProfileNames []string, bundleNames []string, fields []string, allowedChangedFields []string, expectedFromValues map[string]string, expectedToValues map[string]string, assertFromRules map[string][]string, assertToRules map[string][]string, assertFromGroups map[string][]config.LimitClassDigestAssertionGroup, assertToGroups map[string][]config.LimitClassDigestAssertionGroup) (limitClassDigestProfileExplanationBundleDiff, bool) {
	fromBundle, ok := explainLimitClassDigestTargetFields(cfg, fromWebhook, fromProfile, bundleNames, fields)
	if !ok {
		return limitClassDigestProfileExplanationBundleDiff{}, false
	}
	toBundle, ok := explainLimitClassDigestTargetFields(cfg, toWebhook, toProfile, bundleNames, fields)
	if !ok {
		return limitClassDigestProfileExplanationBundleDiff{}, false
	}
	fieldDiffs := make(map[string]limitClassDigestProfileExplanationDiff, len(fields))
	changedFields := make([]string, 0, len(fields))
	unexpectedChangedFields := make([]string, 0)
	assertionFailures := make([]limitClassDigestProfileAssertionFailure, 0)
	allowedChangedSet := map[string]struct{}{}
	for _, field := range allowedChangedFields {
		allowedChangedSet[field] = struct{}{}
	}
	for _, field := range fields {
		diff := buildLimitClassDigestProfileExplanationDiff(fromBundle.Explanations[field], toBundle.Explanations[field])
		fieldDiffs[field] = diff
		if expected, ok := expectedFromValues[field]; ok {
			expectedValue := parseLimitClassDigestExpectedValue(expected)
			if !reflect.DeepEqual(expectedValue, fromBundle.Explanations[field].FinalValue) {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side:     "from",
					Field:    field,
					Expected: expectedValue,
					Actual:   fromBundle.Explanations[field].FinalValue,
				})
			}
		}
		if expected, ok := expectedToValues[field]; ok {
			expectedValue := parseLimitClassDigestExpectedValue(expected)
			if !reflect.DeepEqual(expectedValue, toBundle.Explanations[field].FinalValue) {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side:     "to",
					Field:    field,
					Expected: expectedValue,
					Actual:   toBundle.Explanations[field].FinalValue,
				})
			}
		}
		for _, rule := range assertFromRules[field] {
			if expectedValue, actualValue, passed := evaluateLimitClassDigestAssertionRule(rule, fromBundle.Explanations[field].FinalValue); !passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "from", Field: field, Rule: rule, Expected: expectedValue, Actual: actualValue,
				})
			}
		}
		for _, rule := range assertToRules[field] {
			if expectedValue, actualValue, passed := evaluateLimitClassDigestAssertionRule(rule, toBundle.Explanations[field].FinalValue); !passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "to", Field: field, Rule: rule, Expected: expectedValue, Actual: actualValue,
				})
			}
		}
		for _, group := range assertFromGroups[field] {
			result := evaluateLimitClassDigestAssertionGroup(group, fromBundle.Explanations[field].FinalValue)
			if !result.Passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "from", Field: field, Rule: formatLimitClassDigestAssertionGroup(group), Expected: result.Expected, Actual: result.Actual,
				})
			}
		}
		for _, group := range assertToGroups[field] {
			result := evaluateLimitClassDigestAssertionGroup(group, toBundle.Explanations[field].FinalValue)
			if !result.Passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "to", Field: field, Rule: formatLimitClassDigestAssertionGroup(group), Expected: result.Expected, Actual: result.Actual,
				})
			}
		}
		if diff.FinalChanged || len(diff.ChangedStages) > 0 {
			changedFields = append(changedFields, field)
			if len(allowedChangedSet) > 0 {
				if _, ok := allowedChangedSet[field]; !ok {
					unexpectedChangedFields = append(unexpectedChangedFields, field)
				}
			}
		}
	}
	return limitClassDigestProfileExplanationBundleDiff{
		Bundles:                 append([]string(nil), bundleNames...),
		DiffProfiles:            append([]string(nil), diffProfileNames...),
		FromRole:                fromRole,
		ToRole:                  toRole,
		Fields:                  append([]string(nil), fields...),
		From:                    fromBundle.Inspection,
		To:                      toBundle.Inspection,
		FieldDiffs:              fieldDiffs,
		ChangedFields:           changedFields,
		UnexpectedChangedFields: unexpectedChangedFields,
		AssertionFailures:       assertionFailures,
	}, true
}
