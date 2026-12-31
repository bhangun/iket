package config

import (
	"fmt"
	"github.com/bhangun/iket/pkg/core/errors"
	"regexp"
	"strings"
	"time"
)

func validateNotificationWebhookLimitAlertFilters(field string, webhook NotificationWebhook, bucketClasses map[string]LimitAlertBucketClassConfig, hiddenStrategyPolicyPresets map[string]LimitClassDigestHiddenStrategyPolicy) error {
	switch strings.ToLower(strings.TrimSpace(webhook.MinLimitAlertSeverity)) {
	case "", "warning", "elevated", "critical":
	default:
		return errors.NewValidationError(field+".minLimitAlertSeverity", "notification webhook minLimitAlertSeverity must be warning, elevated, or critical")
	}
	if webhook.MinLimitAlertBucketClassPriority < 0 {
		return errors.NewValidationError(field+".minLimitAlertBucketClassPriority", "notification webhook minLimitAlertBucketClassPriority must be zero or greater")
	}
	for _, digestType := range webhook.LimitClassDigestTypes {
		switch strings.ToLower(strings.TrimSpace(digestType)) {
		case "alert", "snooze":
		default:
			return errors.NewValidationError(field+".limitClassDigestTypes", "notification webhook limitClassDigestTypes must contain only alert or snooze")
		}
	}
	for _, digestType := range webhook.LimitClassDigestSummaryOnlyTypes {
		switch strings.ToLower(strings.TrimSpace(digestType)) {
		case "alert", "snooze":
		default:
			return errors.NewValidationError(field+".limitClassDigestSummaryOnlyTypes", "notification webhook limitClassDigestSummaryOnlyTypes must contain only alert or snooze")
		}
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestMinSeverity)) {
	case "", "warning", "elevated", "critical":
	default:
		return errors.NewValidationError(field+".limitClassDigestMinSeverity", "notification webhook limitClassDigestMinSeverity must be warning, elevated, or critical")
	}
	for _, severity := range webhook.LimitClassDigestSeverities {
		switch strings.ToLower(strings.TrimSpace(severity)) {
		case "warning", "elevated", "critical":
		default:
			return errors.NewValidationError(field+".limitClassDigestSeverities", "notification webhook limitClassDigestSeverities must contain only warning, elevated, or critical")
		}
	}
	if webhook.LimitClassDigestMinBucketClassPriority < 0 {
		return errors.NewValidationError(field+".limitClassDigestMinBucketClassPriority", "notification webhook limitClassDigestMinBucketClassPriority must be zero or greater")
	}
	if webhook.LimitClassDigestMaxBucketClasses < 0 {
		return errors.NewValidationError(field+".limitClassDigestMaxBucketClasses", "notification webhook limitClassDigestMaxBucketClasses must be zero or greater")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestMinSummarySeverity)) {
	case "", "warning", "elevated", "critical":
	default:
		return errors.NewValidationError(field+".limitClassDigestMinSummarySeverity", "notification webhook limitClassDigestMinSummarySeverity must be warning, elevated, or critical")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestSummarySortMode)) {
	case "", "priority_first", "severity_first", "count_first":
	default:
		return errors.NewValidationError(field+".limitClassDigestSummarySortMode", "notification webhook limitClassDigestSummarySortMode must be priority_first, severity_first, or count_first")
	}
	if webhook.LimitClassDigestMinSummaryBucketClassPriority < 0 {
		return errors.NewValidationError(field+".limitClassDigestMinSummaryBucketClassPriority", "notification webhook limitClassDigestMinSummaryBucketClassPriority must be zero or greater")
	}
	if webhook.LimitClassDigestMinSummaryCount < 0 {
		return errors.NewValidationError(field+".limitClassDigestMinSummaryCount", "notification webhook limitClassDigestMinSummaryCount must be zero or greater")
	}
	for _, reason := range webhook.LimitClassDigestOverflowReasons {
		switch strings.ToLower(strings.TrimSpace(reason)) {
		case "low_severity", "low_priority", "low_count", "max_summary_budget":
		default:
			return errors.NewValidationError(field+".limitClassDigestOverflowReasons", "notification webhook limitClassDigestOverflowReasons must contain only low_severity, low_priority, low_count, or max_summary_budget")
		}
	}
	for reason, label := range webhook.LimitClassDigestOverflowReasonLabels {
		switch strings.ToLower(strings.TrimSpace(reason)) {
		case "low_severity", "low_priority", "low_count", "max_summary_budget":
		default:
			return errors.NewValidationError(field+".limitClassDigestOverflowReasonLabels", "notification webhook limitClassDigestOverflowReasonLabels keys must be low_severity, low_priority, low_count, or max_summary_budget")
		}
		if strings.TrimSpace(label) == "" {
			return errors.NewValidationError(field+".limitClassDigestOverflowReasonLabels", "notification webhook limitClassDigestOverflowReasonLabels values must not be empty")
		}
	}
	for groupLabel, reasons := range webhook.LimitClassDigestOverflowReasonGroups {
		if strings.TrimSpace(groupLabel) == "" {
			return errors.NewValidationError(field+".limitClassDigestOverflowReasonGroups", "notification webhook limitClassDigestOverflowReasonGroups labels must not be empty")
		}
		if len(reasons) == 0 {
			return errors.NewValidationError(field+".limitClassDigestOverflowReasonGroups", "notification webhook limitClassDigestOverflowReasonGroups values must include at least one raw reason")
		}
		for _, reason := range reasons {
			switch strings.ToLower(strings.TrimSpace(reason)) {
			case "low_severity", "low_priority", "low_count", "max_summary_budget":
			default:
				return errors.NewValidationError(field+".limitClassDigestOverflowReasonGroups", "notification webhook limitClassDigestOverflowReasonGroups values must contain only low_severity, low_priority, low_count, or max_summary_budget")
			}
		}
	}
	for _, label := range webhook.LimitClassDigestOverflowReasonOrder {
		if strings.TrimSpace(label) == "" {
			return errors.NewValidationError(field+".limitClassDigestOverflowReasonOrder", "notification webhook limitClassDigestOverflowReasonOrder must not contain empty values")
		}
	}
	if webhook.LimitClassDigestMaxOverflowReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestMaxOverflowReasons", "notification webhook limitClassDigestMaxOverflowReasons must be zero or greater")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketMode)) {
	case "", "summary", "detailed":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMode", "notification webhook limitClassDigestTruncatedReasonBucketMode must be summary or detailed")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketMinSeverity)) {
	case "", "warning", "elevated", "critical":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverity", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverity must be warning, elevated, or critical")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketSortMode)) {
	case "", "custom_order_first", "severity_first", "count_first":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketSortMode", "notification webhook limitClassDigestTruncatedReasonBucketSortMode must be custom_order_first, severity_first, or count_first")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketDominantReasonStrategy)) {
	case "", "default", "severity_first", "count_first":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketDominantReasonStrategy", "notification webhook limitClassDigestTruncatedReasonBucketDominantReasonStrategy must be default, severity_first, or count_first")
	}
	for _, strategy := range webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder {
		switch strings.ToLower(strings.TrimSpace(strategy)) {
		case "exact_severity", "min_severity", "max_reasons":
		default:
			return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyOrder", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyOrder must contain only exact_severity, min_severity, or max_reasons")
		}
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode)) {
	case "", "order_first", "most_hidden_reasons", "most_hidden_items", "weighted_score":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode must be order_first, most_hidden_reasons, most_hidden_items, or weighted_score")
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPresetChain(field+".limitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPreset(field+".limitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateLimitClassDigestHiddenStrategyPolicy(field+".limitClassDigestTruncatedReasonBucketExactSeverityPolicy", webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode)) {
	case "", "order_first", "most_hidden_reasons", "most_hidden_items", "weighted_score":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityDominantMode", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityDominantMode must be order_first, most_hidden_reasons, most_hidden_items, or weighted_score")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode)) {
	case "", "order_first", "most_hidden_reasons", "most_hidden_items", "weighted_score":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityDominantMode", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityDominantMode must be order_first, most_hidden_reasons, most_hidden_items, or weighted_score")
	}
	switch strings.ToLower(strings.TrimSpace(webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode)) {
	case "", "order_first", "most_hidden_reasons", "most_hidden_items", "weighted_score":
	default:
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsDominantMode", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsDominantMode must be order_first, most_hidden_reasons, most_hidden_items, or weighted_score")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyItemCap", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyItemCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketHiddenStrategyMinItems", "notification webhook limitClassDigestTruncatedReasonBucketHiddenStrategyMinItems must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityPriorityCap", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityPriorityCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityReasonCap", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityReasonCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityItemCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityItemCap", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityItemCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityReasonWeight", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityReasonWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityItemWeight", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityItemWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityMinReasons", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityMinReasons must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketExactSeverityMinItems < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketExactSeverityMinItems", "notification webhook limitClassDigestTruncatedReasonBucketExactSeverityMinItems must be zero or greater")
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPresetChain(field+".limitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain", webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPreset(field+".limitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset", webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateLimitClassDigestHiddenStrategyPolicy(field+".limitClassDigestTruncatedReasonBucketMinSeverityPolicy", webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy); err != nil {
		return err
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityPriorityCap", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityPriorityCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityReasonCap", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityReasonCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityItemCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityItemCap", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityItemCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityReasonWeight", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityReasonWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityItemWeight", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityItemWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityMinReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityMinReasons", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityMinReasons must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMinSeverityMinItems < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMinSeverityMinItems", "notification webhook limitClassDigestTruncatedReasonBucketMinSeverityMinItems must be zero or greater")
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPresetChain(field+".limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain", webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateNotificationWebhookHiddenStrategyPolicyPreset(field+".limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset", webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset, hiddenStrategyPolicyPresets); err != nil {
		return err
	}
	if err := validateLimitClassDigestHiddenStrategyPolicy(field+".limitClassDigestTruncatedReasonBucketMaxReasonsPolicy", webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy); err != nil {
		return err
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsReasonCap", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsReasonCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsItemCap", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsItemCap must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsItemWeight", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsItemWeight must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsMinReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsMinReasons", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsMinReasons must be zero or greater")
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasonsMinItems < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasonsMinItems", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasonsMinItems must be zero or greater")
	}
	for _, severity := range webhook.LimitClassDigestTruncatedReasonBucketSeverities {
		switch strings.ToLower(strings.TrimSpace(severity)) {
		case "warning", "elevated", "critical":
		default:
			return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketSeverities", "notification webhook limitClassDigestTruncatedReasonBucketSeverities must contain only warning, elevated, or critical")
		}
	}
	if webhook.LimitClassDigestTruncatedReasonBucketMaxReasons < 0 {
		return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketMaxReasons", "notification webhook limitClassDigestTruncatedReasonBucketMaxReasons must be zero or greater")
	}
	for _, label := range webhook.LimitClassDigestTruncatedReasonBucketReasonOrder {
		if strings.TrimSpace(label) == "" {
			return errors.NewValidationError(field+".limitClassDigestTruncatedReasonBucketReasonOrder", "notification webhook limitClassDigestTruncatedReasonBucketReasonOrder must not contain empty values")
		}
	}
	if webhook.LimitClassDigestMaxSummaryBucketClasses < 0 {
		return errors.NewValidationError(field+".limitClassDigestMaxSummaryBucketClasses", "notification webhook limitClassDigestMaxSummaryBucketClasses must be zero or greater")
	}
	for _, limitType := range webhook.LimitAlertTypes {
		switch strings.ToLower(strings.TrimSpace(limitType)) {
		case "", "rate_limit", "concurrency_limit", "concurrency_queued", "concurrency_queue_full":
		default:
			return errors.NewValidationError(field+".limitAlertTypes", "notification webhook limitAlertTypes must contain only rate_limit, concurrency_limit, concurrency_queued, or concurrency_queue_full")
		}
	}
	for _, keyType := range webhook.LimitAlertKeyTypes {
		switch strings.ToLower(strings.TrimSpace(keyType)) {
		case "", "ip", "header", "api_key", "jwt_sub":
		default:
			return errors.NewValidationError(field+".limitAlertKeyTypes", "notification webhook limitAlertKeyTypes must contain only ip, header, api_key, or jwt_sub")
		}
	}
	for _, bucketClass := range webhook.LimitAlertBucketClasses {
		className := strings.TrimSpace(bucketClass)
		if className == "" {
			return errors.NewValidationError(field+".limitAlertBucketClasses", "notification webhook limitAlertBucketClasses must not contain empty values")
		}
		if _, ok := bucketClasses[className]; !ok {
			return errors.NewValidationError(field+".limitAlertBucketClasses", "notification webhook limitAlertBucketClasses must reference defined security.limitAlertBucketClasses entries")
		}
	}
	if strings.TrimSpace(webhook.LimitAlertBucketIDRegex) != "" {
		if _, err := regexp.Compile(strings.TrimSpace(webhook.LimitAlertBucketIDRegex)); err != nil {
			return errors.NewValidationError(field+".limitAlertBucketIDRegex", "notification webhook limitAlertBucketIDRegex must be a valid regex")
		}
	}
	if strings.TrimSpace(webhook.LimitAlertCooldown) != "" {
		if _, err := time.ParseDuration(strings.TrimSpace(webhook.LimitAlertCooldown)); err != nil {
			return errors.NewValidationError(field+".limitAlertCooldown", "notification webhook limitAlertCooldown must use a valid duration format")
		}
	}
	if strings.TrimSpace(webhook.LimitClassSnoozeExpiryCooldown) != "" {
		if _, err := time.ParseDuration(strings.TrimSpace(webhook.LimitClassSnoozeExpiryCooldown)); err != nil {
			return errors.NewValidationError(field+".limitClassSnoozeExpiryCooldown", "notification webhook limitClassSnoozeExpiryCooldown must use a valid duration format")
		}
	}
	if strings.TrimSpace(webhook.LimitClassSnoozeExpiryWithin) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(webhook.LimitClassSnoozeExpiryWithin))
		if err != nil || parsed <= 0 {
			return errors.NewValidationError(field+".limitClassSnoozeExpiryWithin", "notification webhook limitClassSnoozeExpiryWithin must use a positive duration format")
		}
	}
	for _, stage := range webhook.LimitClassSnoozeExpiryStages {
		switch strings.ToLower(strings.TrimSpace(stage)) {
		case "warning", "elevated", "critical":
		default:
			return errors.NewValidationError(field+".limitClassSnoozeExpiryStages", "notification webhook limitClassSnoozeExpiryStages must contain only warning, elevated, or critical")
		}
	}
	for _, eventType := range webhook.LimitClassSnoozeEventTypes {
		switch strings.ToLower(strings.TrimSpace(eventType)) {
		case "digest", "expiring", "stage_changed", "resumed":
		default:
			return errors.NewValidationError(field+".limitClassSnoozeEventTypes", "notification webhook limitClassSnoozeEventTypes must contain only digest, expiring, stage_changed, or resumed")
		}
	}
	return nil
}

func validateLimitClassDigestHiddenStrategyPolicy(field string, policy *LimitClassDigestHiddenStrategyPolicy) error {
	if policy == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(policy.DominantMode)) {
	case "", "order_first", "most_hidden_reasons", "most_hidden_items", "weighted_score":
	default:
		return errors.NewValidationError(field+".dominantMode", "notification webhook hidden strategy policy dominantMode must be order_first, most_hidden_reasons, most_hidden_items, or weighted_score")
	}
	if policy.MinReasons < 0 {
		return errors.NewValidationError(field+".minReasons", "notification webhook hidden strategy policy minReasons must be zero or greater")
	}
	if policy.MinItems < 0 {
		return errors.NewValidationError(field+".minItems", "notification webhook hidden strategy policy minItems must be zero or greater")
	}
	if policy.PriorityWeight < 0 {
		return errors.NewValidationError(field+".priorityWeight", "notification webhook hidden strategy policy priorityWeight must be zero or greater")
	}
	if policy.ReasonWeight < 0 {
		return errors.NewValidationError(field+".reasonWeight", "notification webhook hidden strategy policy reasonWeight must be zero or greater")
	}
	if policy.ItemWeight < 0 {
		return errors.NewValidationError(field+".itemWeight", "notification webhook hidden strategy policy itemWeight must be zero or greater")
	}
	if policy.PriorityCap < 0 {
		return errors.NewValidationError(field+".priorityCap", "notification webhook hidden strategy policy priorityCap must be zero or greater")
	}
	if policy.ReasonCap < 0 {
		return errors.NewValidationError(field+".reasonCap", "notification webhook hidden strategy policy reasonCap must be zero or greater")
	}
	if policy.ItemCap < 0 {
		return errors.NewValidationError(field+".itemCap", "notification webhook hidden strategy policy itemCap must be zero or greater")
	}
	return nil
}

func validateNotificationWebhookHiddenStrategyPolicyPreset(field, presetName string, presets map[string]LimitClassDigestHiddenStrategyPolicy) error {
	presetName = strings.TrimSpace(presetName)
	if presetName == "" {
		return nil
	}
	if _, ok := presets[presetName]; !ok {
		return errors.NewValidationError(field, "notification webhook hidden strategy policy preset must reference a defined security.limitClassDigestHiddenStrategyPolicyPresets entry")
	}
	return nil
}

func validateNotificationWebhookHiddenStrategyPolicyPresetChain(field string, presetChain []string, presets map[string]LimitClassDigestHiddenStrategyPolicy) error {
	for _, presetName := range presetChain {
		resolvedName := strings.TrimSpace(presetName)
		if resolvedName == "" {
			return errors.NewValidationError(field, "notification webhook hidden strategy policy preset chain must not contain empty preset names")
		}
		if _, ok := presets[resolvedName]; !ok {
			return errors.NewValidationError(field, "notification webhook hidden strategy policy preset chain must reference defined security.limitClassDigestHiddenStrategyPolicyPresets entries")
		}
	}
	return nil
}

func validateLimitAlertBucketClassConfig(field string, classConfig LimitAlertBucketClassConfig) error {
	if !IsBucketedLimitKeyType(classConfig.KeyType) {
		return errors.NewValidationError(field+".keyType", "limit alert bucket class keyType must be "+SupportedBucketedLimitKeyTypeValues)
	}
	if strings.TrimSpace(classConfig.BucketRegex) == "" {
		return errors.NewValidationError(field+".bucketRegex", "limit alert bucket class bucketRegex is required")
	}
	if _, err := regexp.Compile(strings.TrimSpace(classConfig.BucketRegex)); err != nil {
		return errors.NewValidationError(field+".bucketRegex", "limit alert bucket class bucketRegex must be a valid regex")
	}
	if classConfig.Priority < 0 {
		return errors.NewValidationError(field+".priority", "limit alert bucket class priority must be zero or greater")
	}
	var elevatedWithin time.Duration
	if strings.TrimSpace(classConfig.SnoozeElevatedWithin) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(classConfig.SnoozeElevatedWithin))
		if err != nil || parsed <= 0 {
			return errors.NewValidationError(field+".snoozeElevatedWithin", "limit alert bucket class snoozeElevatedWithin must use a positive duration format")
		}
		elevatedWithin = parsed
	}
	if strings.TrimSpace(classConfig.SnoozeCriticalWithin) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(classConfig.SnoozeCriticalWithin))
		if err != nil || parsed <= 0 {
			return errors.NewValidationError(field+".snoozeCriticalWithin", "limit alert bucket class snoozeCriticalWithin must use a positive duration format")
		}
		if elevatedWithin > 0 && parsed > elevatedWithin {
			return errors.NewValidationError(field+".snoozeCriticalWithin", "limit alert bucket class snoozeCriticalWithin must be less than or equal to snoozeElevatedWithin")
		}
	}
	for _, eventType := range classConfig.SnoozeEventTypes {
		switch strings.ToLower(strings.TrimSpace(eventType)) {
		case "expiring", "stage_changed", "resumed":
		default:
			return errors.NewValidationError(field+".snoozeEventTypes", "limit alert bucket class snoozeEventTypes must contain only expiring, stage_changed, or resumed")
		}
	}
	return nil
}

func validateLimiterClassPolicyPreset(field string, preset LimiterClassPolicyPreset, bucketClasses map[string]LimitAlertBucketClassConfig) error {
	if strings.TrimSpace(preset.BucketClass) == "" {
		return errors.NewValidationError(field+".bucketClass", "limiter class preset bucketClass is required")
	}
	classConfig, ok := bucketClasses[strings.TrimSpace(preset.BucketClass)]
	if !ok {
		return errors.NewValidationError(field+".bucketClass", "limiter class preset bucketClass must reference a defined security.limitAlertBucketClasses entry")
	}
	if preset.RateRequestsPerSecond < 0 {
		return errors.NewValidationError(field+".rateRequestsPerSecond", "limiter class preset rateRequestsPerSecond must be zero or greater")
	}
	if preset.RateBurst < 0 {
		return errors.NewValidationError(field+".rateBurst", "limiter class preset rateBurst must be zero or greater")
	}
	if preset.RateRequestsPerSecond == 0 && preset.RateBurst > 0 {
		return errors.NewValidationError(field+".rateRequestsPerSecond", "limiter class preset rateRequestsPerSecond must be positive when rateBurst is set")
	}
	if preset.RateRequestsPerSecond > 0 && preset.RateBurst == 0 {
		return errors.NewValidationError(field+".rateBurst", "limiter class preset rateBurst must be positive when rateRequestsPerSecond is set")
	}
	if preset.ConcurrencyMaxInFlight < 0 {
		return errors.NewValidationError(field+".concurrencyMaxInFlight", "limiter class preset concurrencyMaxInFlight must be zero or greater")
	}
	if preset.ConcurrencyMaxQueueDepth < 0 {
		return errors.NewValidationError(field+".concurrencyMaxQueueDepth", "limiter class preset concurrencyMaxQueueDepth must be zero or greater")
	}
	if err := validateOptionalPositiveDuration(field+".concurrencyQueueTimeout", preset.ConcurrencyQueueTimeout, "limiter class preset concurrencyQueueTimeout must use a valid positive duration format"); err != nil {
		return err
	}
	if preset.AlertMinCount < 0 {
		return errors.NewValidationError(field+".alertMinCount", "limiter class preset alertMinCount must be zero or greater")
	}
	switch strings.ToLower(strings.TrimSpace(preset.AlertMinSeverity)) {
	case "", "warning", "elevated", "critical":
	default:
		return errors.NewValidationError(field+".alertMinSeverity", "limiter class preset alertMinSeverity must be warning, elevated, or critical")
	}
	if err := validateLimitAlertTypePolicies(field+".alertLimitTypePolicies", preset.AlertLimitTypePolicies); err != nil {
		return err
	}
	if !IsBucketedLimitKeyType(classConfig.KeyType) {
		return errors.NewValidationError(field+".bucketClass", "limiter class preset bucketClass must reference a bucketed key type")
	}
	return nil
}

func validateLimitClassDigestExplainAssertionRules(field string, rules map[string][]string) error {
	for name, entries := range rules {
		resolvedName := strings.TrimSpace(name)
		if resolvedName == "" {
			return errors.NewValidationError(field, "limit class digest explain assertion rules must not contain empty field names")
		}
		for _, entry := range entries {
			resolvedEntry := strings.TrimSpace(entry)
			if resolvedEntry == "" {
				return errors.NewValidationError(field+"."+resolvedName, "limit class digest explain assertion rules must not contain empty values")
			}
			if err := validateLimitClassDigestExplainAssertionRule(field+"."+resolvedName, resolvedEntry); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateLimitClassDigestExplainAssertionGroups(field string, groups map[string][]LimitClassDigestAssertionGroup) error {
	for name, entries := range groups {
		resolvedName := strings.TrimSpace(name)
		if resolvedName == "" {
			return errors.NewValidationError(field, "limit class digest explain assertion groups must not contain empty field names")
		}
		for idx, group := range entries {
			if err := validateLimitClassDigestExplainAssertionGroup(fmt.Sprintf("%s.%s[%d]", field, resolvedName, idx), group); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateLimitClassDigestAssertionPreset(field string, preset LimitClassDigestAssertionPreset, presets map[string]LimitClassDigestAssertionPreset) error {
	for _, presetName := range preset.PresetChain {
		resolved := strings.TrimSpace(presetName)
		if resolved == "" {
			return errors.NewValidationError(field+".presetChain", "limit class digest assertion preset chains must not contain empty preset names")
		}
		if _, ok := presets[resolved]; !ok {
			return errors.NewValidationError(field+".presetChain", "limit class digest assertion preset chains must reference defined security.limitClassDigestAssertionPresets entries")
		}
	}
	if len(preset.PresetChain) == 0 && len(preset.Rules) == 0 && len(preset.Groups) == 0 {
		return errors.NewValidationError(field, "limit class digest assertion presets must include at least one presetChain entry, rule, or group")
	}
	for _, rule := range preset.Rules {
		if err := validateLimitClassDigestExplainAssertionRule(field+".rules", strings.TrimSpace(rule)); err != nil {
			return err
		}
	}
	for idx, group := range preset.Groups {
		if err := validateLimitClassDigestExplainAssertionGroup(fmt.Sprintf("%s.groups[%d]", field, idx), group); err != nil {
			return err
		}
	}
	if err := detectLimitClassDigestAssertionPresetCycle(field, strings.TrimPrefix(field, "security.limitClassDigestAssertionPresets."), presets, map[string]bool{}, map[string]bool{}); err != nil {
		return err
	}
	return nil
}

func validateLimitClassDigestAssertionGroupPreset(field string, preset LimitClassDigestAssertionGroupPreset, presets map[string]LimitClassDigestAssertionGroupPreset) error {
	for _, presetName := range preset.PresetChain {
		resolved := strings.TrimSpace(presetName)
		if resolved == "" {
			return errors.NewValidationError(field+".presetChain", "limit class digest assertion group preset chains must not contain empty preset names")
		}
		if _, ok := presets[resolved]; !ok {
			return errors.NewValidationError(field+".presetChain", "limit class digest assertion group preset chains must reference defined security.limitClassDigestAssertionGroupPresets entries")
		}
	}
	if len(preset.PresetChain) == 0 && len(preset.Groups) == 0 {
		return errors.NewValidationError(field, "limit class digest assertion group presets must include at least one presetChain entry or group")
	}
	for idx, group := range preset.Groups {
		if err := validateLimitClassDigestExplainAssertionGroup(fmt.Sprintf("%s.groups[%d]", field, idx), group); err != nil {
			return err
		}
	}
	if err := detectLimitClassDigestAssertionGroupPresetCycle(field, strings.TrimPrefix(field, "security.limitClassDigestAssertionGroupPresets."), presets, map[string]bool{}, map[string]bool{}); err != nil {
		return err
	}
	return nil
}

func detectLimitClassDigestAssertionPresetCycle(field string, current string, presets map[string]LimitClassDigestAssertionPreset, visiting map[string]bool, visited map[string]bool) error {
	if current == "" {
		return nil
	}
	if visited[current] {
		return nil
	}
	if visiting[current] {
		return errors.NewValidationError(field+".presetChain", "limit class digest assertion preset chains must not contain cycles")
	}
	preset, ok := presets[current]
	if !ok {
		return nil
	}
	visiting[current] = true
	for _, name := range preset.PresetChain {
		if err := detectLimitClassDigestAssertionPresetCycle(field, strings.TrimSpace(name), presets, visiting, visited); err != nil {
			return err
		}
	}
	delete(visiting, current)
	visited[current] = true
	return nil
}

func detectLimitClassDigestAssertionGroupPresetCycle(field string, current string, presets map[string]LimitClassDigestAssertionGroupPreset, visiting map[string]bool, visited map[string]bool) error {
	if current == "" {
		return nil
	}
	if visited[current] {
		return nil
	}
	if visiting[current] {
		return errors.NewValidationError(field+".presetChain", "limit class digest assertion group preset chains must not contain cycles")
	}
	preset, ok := presets[current]
	if !ok {
		return nil
	}
	visiting[current] = true
	for _, name := range preset.PresetChain {
		if err := detectLimitClassDigestAssertionGroupPresetCycle(field, strings.TrimSpace(name), presets, visiting, visited); err != nil {
			return err
		}
	}
	delete(visiting, current)
	visited[current] = true
	return nil
}

func validateLimitClassDigestAssertionPresetRefs(field string, refs map[string][]string, presets map[string]LimitClassDigestAssertionPreset) error {
	for name, entries := range refs {
		resolvedName := strings.TrimSpace(name)
		if resolvedName == "" {
			return errors.NewValidationError(field, "limit class digest assertion preset references must not contain empty field names")
		}
		for _, entry := range entries {
			resolvedEntry := strings.TrimSpace(entry)
			if resolvedEntry == "" {
				return errors.NewValidationError(field+"."+resolvedName, "limit class digest assertion preset references must not contain empty preset names")
			}
			if _, ok := presets[resolvedEntry]; !ok {
				return errors.NewValidationError(field+"."+resolvedName, "limit class digest assertion preset references must point to defined security.limitClassDigestAssertionPresets entries")
			}
		}
	}
	return nil
}

func validateLimitClassDigestAssertionGroupPresetRefs(field string, refs map[string][]string, presets map[string]LimitClassDigestAssertionGroupPreset) error {
	for name, entries := range refs {
		resolvedName := strings.TrimSpace(name)
		if resolvedName == "" {
			return errors.NewValidationError(field, "limit class digest assertion group preset references must not contain empty kind names")
		}
		for _, entry := range entries {
			resolvedEntry := strings.TrimSpace(entry)
			if resolvedEntry == "" {
				return errors.NewValidationError(field+"."+resolvedName, "limit class digest assertion group preset references must not contain empty preset names")
			}
			if _, ok := presets[resolvedEntry]; !ok {
				return errors.NewValidationError(field+"."+resolvedName, "limit class digest assertion group preset references must point to defined security.limitClassDigestAssertionGroupPresets entries")
			}
		}
	}
	return nil
}

func validateLimitClassDigestExplainAssertionGroup(field string, group LimitClassDigestAssertionGroup) error {
	operator := strings.ToLower(strings.TrimSpace(group.Operator))
	switch operator {
	case "allof", "anyof", "noneof":
	default:
		return errors.NewValidationError(field+".operator", "limit class digest explain assertion group operator must be allOf, anyOf, or noneOf")
	}
	if len(group.Rules) == 0 && len(group.Groups) == 0 {
		return errors.NewValidationError(field, "limit class digest explain assertion groups must include at least one rule or nested group")
	}
	for _, rule := range group.Rules {
		if err := validateLimitClassDigestExplainAssertionRule(field+".rules", strings.TrimSpace(rule)); err != nil {
			return err
		}
	}
	for idx, nested := range group.Groups {
		if err := validateLimitClassDigestExplainAssertionGroup(fmt.Sprintf("%s.groups[%d]", field, idx), nested); err != nil {
			return err
		}
	}
	return nil
}

func validateLimitClassDigestExplainAssertionRule(field string, rule string) error {
	switch {
	case rule == "exists":
	case strings.HasPrefix(rule, "contains:"),
		strings.HasPrefix(rule, "not_contains:"),
		strings.HasPrefix(rule, "regex:"),
		strings.HasPrefix(rule, "lte:"),
		strings.HasPrefix(rule, "gte:"):
		if strings.HasPrefix(rule, "regex:") {
			pattern := strings.TrimSpace(strings.TrimPrefix(rule, "regex:"))
			if pattern == "" {
				return errors.NewValidationError(field, "limit class digest explain regex assertion rules must include a pattern")
			}
			if _, err := regexp.Compile(pattern); err != nil {
				return errors.NewValidationError(field, "limit class digest explain regex assertion rules must use a valid regex")
			}
		}
	default:
		return errors.NewValidationError(field, "limit class digest explain assertion rules must be exists or start with contains:, not_contains:, regex:, lte:, or gte:")
	}
	return nil
}
