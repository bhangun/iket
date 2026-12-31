package api

import (
	"encoding/json"
	"reflect"
	"sort"
	"strings"
	"github.com/bhangun/iket/pkg/config"
)

func explainLimitClassDigestTargetField(cfg *config.Config, webhookName string, profileName string, fieldName string) (limitClassDigestProfileExplanation, bool) {
	inspection, ok := inspectLimitClassDigestTarget(cfg, webhookName, profileName)
	if !ok {
		return limitClassDigestProfileExplanation{}, false
	}
	finalValue, ok := inspection.EffectiveProfile[fieldName]
	if !ok {
		return limitClassDigestProfileExplanation{}, false
	}
	var stages []limitClassDigestProfileExplainStage
	if inspection.TargetType == "webhook" {
		stages = explainWebhookLimitClassDigestFieldStages(cfg, webhookName, fieldName)
	} else {
		stages = explainNamedProfileLimitClassDigestFieldStages(cfg, profileName, fieldName)
	}
	return limitClassDigestProfileExplanation{
		Inspection:  inspection,
		Field:       fieldName,
		FinalValue:  finalValue,
		FinalSource: inspection.FieldSources[fieldName],
		Stages:      stages,
	}, true
}

func explainWebhookLimitClassDigestFieldStages(cfg *config.Config, webhookName string, fieldName string) []limitClassDigestProfileExplainStage {
	var webhook config.NotificationWebhook
	for _, candidate := range cfg.Security.NotificationWebhooks {
		if strings.TrimSpace(candidate.Name) == webhookName {
			webhook = candidate
			break
		}
	}
	currentProfile := config.LimitAlertRecipientProfile{}
	stages := make([]limitClassDigestProfileExplainStage, 0)
	var previousValue interface{}
	for _, profileName := range webhook.LimitClassDigestProfileChain {
		resolvedName := strings.TrimSpace(profileName)
		profile, ok := cfg.Security.LimitClassDigestProfiles[resolvedName]
		if !ok || resolvedName == "" {
			continue
		}
		currentProfile = mergedLimitClassDigestRecipientProfile(currentProfile, profile)
		stages = appendExplainStageIfChanged(stages, "profile_chain:"+resolvedName, "profile_chain:"+resolvedName, notificationWebhookFromLimitAlertRecipientProfile(currentProfile), cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets, fieldName, &previousValue)
	}
	if profileName := strings.TrimSpace(webhook.LimitClassDigestProfile); profileName != "" {
		if profile, ok := cfg.Security.LimitClassDigestProfiles[profileName]; ok {
			currentProfile = mergedLimitClassDigestRecipientProfile(currentProfile, profile)
			stages = appendExplainStageIfChanged(stages, "profile:"+profileName, "profile:"+profileName, notificationWebhookFromLimitAlertRecipientProfile(currentProfile), cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets, fieldName, &previousValue)
		}
	}
	webhookOverlay := limitAlertRecipientProfileFromNotificationWebhook(webhook)
	currentProfile = mergedLimitClassDigestRecipientProfile(currentProfile, webhookOverlay)
	stages = appendExplainStageIfChanged(stages, "webhook", "webhook", notificationWebhookFromLimitAlertRecipientProfile(currentProfile), cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets, fieldName, &previousValue)
	return stages
}

func explainNamedProfileLimitClassDigestFieldStages(cfg *config.Config, profileName string, fieldName string) []limitClassDigestProfileExplainStage {
	resolvedName := strings.TrimSpace(profileName)
	profile, ok := cfg.Security.LimitClassDigestProfiles[resolvedName]
	if !ok || resolvedName == "" {
		return nil
	}
	stages := make([]limitClassDigestProfileExplainStage, 0, 1)
	var previousValue interface{}
	stages = appendExplainStageIfChanged(stages, "profile:"+resolvedName, "profile:"+resolvedName, notificationWebhookFromLimitAlertRecipientProfile(profile), cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets, fieldName, &previousValue)
	return stages
}

func appendExplainStageIfChanged(stages []limitClassDigestProfileExplainStage, stage string, source string, webhook config.NotificationWebhook, presets map[string]config.LimitClassDigestHiddenStrategyPolicy, fieldName string, previousValue *interface{}) []limitClassDigestProfileExplainStage {
	resolvedWebhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(webhook, presets)
	values := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(resolvedWebhook))
	value, ok := values[fieldName]
	if !ok {
		return stages
	}
	changed := !reflect.DeepEqual(*previousValue, value)
	if !changed {
		return stages
	}
	stages = append(stages, limitClassDigestProfileExplainStage{
		Stage:   stage,
		Source:  source,
		Value:   value,
		Changed: true,
	})
	*previousValue = value
	return stages
}

func inspectLimitClassDigestNamedProfile(cfg *config.Config, profileName string) (limitClassDigestProfileInspection, bool) {
	resolvedName := strings.TrimSpace(profileName)
	profile, ok := cfg.Security.LimitClassDigestProfiles[resolvedName]
	if !ok || resolvedName == "" {
		return limitClassDigestProfileInspection{}, false
	}
	resolvedWebhook := resolveNotificationWebhookHiddenStrategyPolicyPresets(notificationWebhookFromLimitAlertRecipientProfile(profile), cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets)
	effectiveMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(resolvedWebhook))
	fieldSources := map[string]string{}
	for key := range effectiveMap {
		fieldSources[key] = "profile:" + resolvedName
	}
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, map[string]interface{}{},
		"limitClassDigestTruncatedReasonBucketExactSeverityPolicy",
		map[string]string{
			"limitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset":      "profile:" + resolvedName,
			"limitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain": "profile:" + resolvedName,
		},
		[]string{"limitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset", "limitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain"},
	)
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, map[string]interface{}{},
		"limitClassDigestTruncatedReasonBucketMinSeverityPolicy",
		map[string]string{
			"limitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset":      "profile:" + resolvedName,
			"limitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain": "profile:" + resolvedName,
		},
		[]string{"limitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset", "limitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain"},
	)
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, map[string]interface{}{},
		"limitClassDigestTruncatedReasonBucketMaxReasonsPolicy",
		map[string]string{
			"limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset":      "profile:" + resolvedName,
			"limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain": "profile:" + resolvedName,
		},
		[]string{"limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset", "limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain"},
	)

	availableProfiles := make([]string, 0, len(cfg.Security.LimitClassDigestProfiles))
	for name := range cfg.Security.LimitClassDigestProfiles {
		availableProfiles = append(availableProfiles, name)
	}
	sort.Strings(availableProfiles)
	return limitClassDigestProfileInspection{
		ProfileName:       resolvedName,
		TargetType:        "profile",
		AppliedProfiles:   []map[string]interface{}{{"name": resolvedName, "source": "profile"}},
		EffectiveProfile:  effectiveMap,
		FieldSources:      fieldSources,
		AvailableProfiles: availableProfiles,
	}, true
}

func inspectLimitClassDigestProfile(cfg *config.Config, webhookName string) (limitClassDigestProfileInspection, bool) {
	var webhook config.NotificationWebhook
	found := false
	for _, candidate := range cfg.Security.NotificationWebhooks {
		if strings.TrimSpace(candidate.Name) == webhookName {
			webhook = candidate
			found = true
			break
		}
	}
	if !found {
		return limitClassDigestProfileInspection{}, false
	}

	_, profileSources, appliedProfiles := resolvedLimitClassDigestProfileStack(webhook, cfg.Security.LimitClassDigestProfiles)
	resolvedWebhook := effectiveNotificationWebhookLimitClassDigestProfile(webhook, cfg.Security.LimitClassDigestProfiles)
	resolvedWebhook = resolveNotificationWebhookHiddenStrategyPolicyPresets(resolvedWebhook, cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets)

	effectiveMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(resolvedWebhook))
	originalMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(webhook))
	fieldSources := map[string]string{}
	for key, value := range effectiveMap {
		if originalValue, ok := originalMap[key]; ok && reflect.DeepEqual(originalValue, value) {
			fieldSources[key] = "webhook"
			continue
		}
		if source, ok := profileSources[key]; ok {
			fieldSources[key] = source
		}
	}
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, originalMap,
		"limitClassDigestTruncatedReasonBucketExactSeverityPolicy",
		profileSources,
		[]string{"limitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset", "limitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain"},
	)
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, originalMap,
		"limitClassDigestTruncatedReasonBucketMinSeverityPolicy",
		profileSources,
		[]string{"limitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset", "limitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain"},
	)
	assignLimitClassDigestPolicyFieldSource(fieldSources, effectiveMap, originalMap,
		"limitClassDigestTruncatedReasonBucketMaxReasonsPolicy",
		profileSources,
		[]string{"limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset", "limitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain"},
	)

	availableProfiles := make([]string, 0, len(cfg.Security.LimitClassDigestProfiles))
	for name := range cfg.Security.LimitClassDigestProfiles {
		availableProfiles = append(availableProfiles, name)
	}
	sort.Strings(availableProfiles)

	return limitClassDigestProfileInspection{
		TargetType:        "webhook",
		WebhookName:       strings.TrimSpace(webhook.Name),
		WebhookURL:        strings.TrimSpace(webhook.URL),
		ProfileChain:      append([]string(nil), webhook.LimitClassDigestProfileChain...),
		Profile:           strings.TrimSpace(webhook.LimitClassDigestProfile),
		AppliedProfiles:   appliedProfiles,
		EffectiveProfile:  effectiveMap,
		FieldSources:      fieldSources,
		AvailableProfiles: availableProfiles,
	}, true
}

func resolvedLimitClassDigestProfileStack(webhook config.NotificationWebhook, profiles map[string]config.LimitAlertRecipientProfile) (config.LimitAlertRecipientProfile, map[string]string, []map[string]interface{}) {
	merged := config.LimitAlertRecipientProfile{}
	fieldSources := map[string]string{}
	applied := []map[string]interface{}{}
	for _, profileName := range webhook.LimitClassDigestProfileChain {
		resolvedName := strings.TrimSpace(profileName)
		profile, ok := profiles[resolvedName]
		if !ok || resolvedName == "" {
			continue
		}
		beforeMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(notificationWebhookFromLimitAlertRecipientProfile(merged)))
		merged = mergedLimitClassDigestRecipientProfile(merged, profile)
		afterMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(notificationWebhookFromLimitAlertRecipientProfile(merged)))
		updateLimitClassDigestInspectionSources(fieldSources, beforeMap, afterMap, "profile_chain:"+resolvedName)
		applied = append(applied, map[string]interface{}{"name": resolvedName, "source": "profile_chain"})
	}
	if profileName := strings.TrimSpace(webhook.LimitClassDigestProfile); profileName != "" {
		if profile, ok := profiles[profileName]; ok {
			beforeMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(notificationWebhookFromLimitAlertRecipientProfile(merged)))
			merged = mergedLimitClassDigestRecipientProfile(merged, profile)
			afterMap := filteredLimitClassDigestInspectionMap(notificationWebhookInspectionMap(notificationWebhookFromLimitAlertRecipientProfile(merged)))
			updateLimitClassDigestInspectionSources(fieldSources, beforeMap, afterMap, "profile:"+profileName)
			applied = append(applied, map[string]interface{}{"name": profileName, "source": "profile"})
		}
	}
	return merged, fieldSources, applied
}

func notificationWebhookInspectionMap(webhook config.NotificationWebhook) map[string]interface{} {
	bytes, err := json.Marshal(webhook)
	if err != nil {
		return map[string]interface{}{}
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		return map[string]interface{}{}
	}
	return decoded
}

func filteredLimitClassDigestInspectionMap(values map[string]interface{}) map[string]interface{} {
	filtered := map[string]interface{}{}
	for key, value := range values {
		if strings.HasPrefix(key, "limitClassDigest") ||
			strings.HasPrefix(key, "limitClassSnooze") ||
			strings.HasPrefix(key, "minLimitAlert") ||
			key == "limitAlertTypes" ||
			key == "limitAlertKeyTypes" ||
			key == "limitAlertBucketClasses" ||
			key == "limitAlertBucketIDRegex" ||
			key == "limitAlertCooldown" {
			filtered[key] = value
		}
	}
	return filtered
}

func updateLimitClassDigestInspectionSources(target map[string]string, before, after map[string]interface{}, label string) {
	for key, value := range after {
		if reflect.DeepEqual(before[key], value) {
			continue
		}
		target[key] = label
	}
}

func assignLimitClassDigestPolicyFieldSource(fieldSources map[string]string, effectiveMap, originalMap map[string]interface{}, policyField string, profileSources map[string]string, fallbackFields []string) {
	if _, ok := effectiveMap[policyField]; !ok {
		return
	}
	if originalValue, ok := originalMap[policyField]; ok && reflect.DeepEqual(originalValue, effectiveMap[policyField]) {
		fieldSources[policyField] = "webhook"
		return
	}
	if _, ok := fieldSources[policyField]; ok {
		return
	}
	for _, field := range fallbackFields {
		if source, ok := profileSources[field]; ok {
			fieldSources[policyField] = source
			return
		}
	}
}
