package api

import (
	"reflect"
	"sort"
	"strings"
	"github.com/bhangun/iket/pkg/config"
)

func buildLimitClassDigestProfileDiff(from, to limitClassDigestProfileInspection) limitClassDigestProfileDiff {
	changedFields := map[string]limitClassDigestProfileFieldDiffEntry{}
	keys := map[string]struct{}{}
	for key := range from.EffectiveProfile {
		keys[key] = struct{}{}
	}
	for key := range to.EffectiveProfile {
		keys[key] = struct{}{}
	}
	sortedKeys := make([]string, 0, len(keys))
	for key := range keys {
		sortedKeys = append(sortedKeys, key)
	}
	sort.Strings(sortedKeys)
	for _, key := range sortedKeys {
		fromValue, fromOk := from.EffectiveProfile[key]
		toValue, toOk := to.EffectiveProfile[key]
		if fromOk && toOk && reflect.DeepEqual(fromValue, toValue) {
			continue
		}
		changedFields[key] = limitClassDigestProfileFieldDiffEntry{
			FromValue:  fromValue,
			ToValue:    toValue,
			FromSource: from.FieldSources[key],
			ToSource:   to.FieldSources[key],
		}
	}
	return limitClassDigestProfileDiff{
		From:          from,
		To:            to,
		ChangedFields: changedFields,
	}
}

func buildLimitClassDigestAssertionPresetDiff(from, to limitClassDigestAssertionPresetInspection) limitClassDigestAssertionPresetDiff {
	changedFields := map[string]limitClassDigestProfileFieldDiffEntry{}
	keys := map[string]struct{}{}
	for key := range from.EffectivePreset {
		keys[key] = struct{}{}
	}
	for key := range to.EffectivePreset {
		keys[key] = struct{}{}
	}
	sortedKeys := make([]string, 0, len(keys))
	for key := range keys {
		sortedKeys = append(sortedKeys, key)
	}
	sort.Strings(sortedKeys)
	for _, key := range sortedKeys {
		fromValue, fromOk := from.EffectivePreset[key]
		toValue, toOk := to.EffectivePreset[key]
		if fromOk && toOk && reflect.DeepEqual(fromValue, toValue) {
			continue
		}
		changedFields[key] = limitClassDigestProfileFieldDiffEntry{
			FromValue:  fromValue,
			ToValue:    toValue,
			FromSource: strings.Join(from.PresetChain, " -> "),
			ToSource:   strings.Join(to.PresetChain, " -> "),
		}
	}
	return limitClassDigestAssertionPresetDiff{
		From:          from,
		To:            to,
		ChangedFields: changedFields,
	}
}

func buildLimitClassDigestAssertionPresetExplanationDiff(from, to limitClassDigestAssertionPresetExplanation) limitClassDigestAssertionPresetExplanationDiff {
	changedStages := map[string]limitClassDigestProfileExplainDiffStage{}
	stageIndex := map[string]limitClassDigestProfileExplainDiffStage{}
	stageOrder := make([]string, 0, len(from.Stages)+len(to.Stages))
	for _, stage := range from.Stages {
		stageOrder = append(stageOrder, stage.Stage)
		stageIndex[stage.Stage] = limitClassDigestProfileExplainDiffStage{
			FromValue:  stage.Value,
			FromSource: stage.Source,
		}
	}
	for _, stage := range to.Stages {
		entry, ok := stageIndex[stage.Stage]
		if !ok {
			stageOrder = append(stageOrder, stage.Stage)
		}
		entry.ToValue = stage.Value
		entry.ToSource = stage.Source
		stageIndex[stage.Stage] = entry
	}
	for _, stageName := range stageOrder {
		entry := stageIndex[stageName]
		if reflect.DeepEqual(entry.FromValue, entry.ToValue) && entry.FromSource == entry.ToSource {
			continue
		}
		changedStages[stageName] = entry
	}
	return limitClassDigestAssertionPresetExplanationDiff{
		Kind:          from.Kind,
		From:          from,
		To:            to,
		FinalChanged:  !reflect.DeepEqual(from.FinalValue, to.FinalValue),
		ChangedStages: changedStages,
	}
}

func buildLimitClassDigestAssertionGroupPresetExplanationDiff(from, to limitClassDigestAssertionGroupPresetExplanation) limitClassDigestAssertionGroupPresetExplanationDiff {
	changedStages := make(map[string]limitClassDigestProfileExplainDiffStage)
	fromStageMap := make(map[string]limitClassDigestProfileExplainStage, len(from.Stages))
	for _, stage := range from.Stages {
		fromStageMap[stage.Stage] = stage
	}
	toStageMap := make(map[string]limitClassDigestProfileExplainStage, len(to.Stages))
	for _, stage := range to.Stages {
		toStageMap[stage.Stage] = stage
	}
	seenStages := make(map[string]struct{})
	for _, stage := range from.Stages {
		seenStages[stage.Stage] = struct{}{}
	}
	for _, stage := range to.Stages {
		seenStages[stage.Stage] = struct{}{}
	}
	stageNames := make([]string, 0, len(seenStages))
	for name := range seenStages {
		stageNames = append(stageNames, name)
	}
	sort.Strings(stageNames)
	for _, stageName := range stageNames {
		fromStage := fromStageMap[stageName]
		toStage := toStageMap[stageName]
		if !reflect.DeepEqual(fromStage.Value, toStage.Value) || fromStage.Source != toStage.Source {
			changedStages[stageName] = limitClassDigestProfileExplainDiffStage{
				FromValue:  fromStage.Value,
				ToValue:    toStage.Value,
				FromSource: fromStage.Source,
				ToSource:   toStage.Source,
			}
		}
	}
	return limitClassDigestAssertionGroupPresetExplanationDiff{
		Kind:          "groups",
		From:          from,
		To:            to,
		FinalChanged:  !reflect.DeepEqual(from.FinalValue, to.FinalValue),
		ChangedStages: changedStages,
	}
}

func buildLimitClassDigestProfileExplanationDiff(from, to limitClassDigestProfileExplanation) limitClassDigestProfileExplanationDiff {
	changedStages := map[string]limitClassDigestProfileExplainDiffStage{}
	stageIndex := map[string]limitClassDigestProfileExplainDiffStage{}
	stageOrder := make([]string, 0, len(from.Stages)+len(to.Stages))
	for _, stage := range from.Stages {
		stageOrder = append(stageOrder, stage.Stage)
		stageIndex[stage.Stage] = limitClassDigestProfileExplainDiffStage{
			FromValue:  stage.Value,
			FromSource: stage.Source,
		}
	}
	for _, stage := range to.Stages {
		entry, ok := stageIndex[stage.Stage]
		if !ok {
			stageOrder = append(stageOrder, stage.Stage)
		}
		entry.ToValue = stage.Value
		entry.ToSource = stage.Source
		stageIndex[stage.Stage] = entry
	}
	for _, stageName := range stageOrder {
		entry := stageIndex[stageName]
		if reflect.DeepEqual(entry.FromValue, entry.ToValue) && entry.FromSource == entry.ToSource {
			continue
		}
		changedStages[stageName] = entry
	}
	return limitClassDigestProfileExplanationDiff{
		Field:         from.Field,
		From:          from,
		To:            to,
		FinalChanged:  !reflect.DeepEqual(from.FinalValue, to.FinalValue) || from.FinalSource != to.FinalSource,
		ChangedStages: changedStages,
	}
}

func normalizeLimitClassDigestExplainFields(values []string) []string {
	seen := map[string]struct{}{}
	fields := make([]string, 0, len(values))
	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			field := strings.TrimSpace(part)
			if field == "" {
				continue
			}
			if _, ok := seen[field]; ok {
				continue
			}
			seen[field] = struct{}{}
			fields = append(fields, field)
		}
	}
	return fields
}

func resolveLimitClassDigestExplainFields(cfg *config.Config, bundleNames []string, explicitFields []string) ([]string, bool) {
	fields := make([]string, 0)
	seen := map[string]struct{}{}
	for _, bundleName := range bundleNames {
		bundle, ok := cfg.Security.LimitClassDigestExplainBundles[bundleName]
		if !ok {
			return nil, false
		}
		for _, field := range bundle.Fields {
			resolvedField := strings.TrimSpace(field)
			if resolvedField == "" {
				continue
			}
			if _, ok := seen[resolvedField]; ok {
				continue
			}
			seen[resolvedField] = struct{}{}
			fields = append(fields, resolvedField)
		}
	}
	for _, field := range normalizeLimitClassDigestExplainFields(explicitFields) {
		if _, ok := seen[field]; ok {
			continue
		}
		seen[field] = struct{}{}
		fields = append(fields, field)
	}
	return fields, true
}

func resolveLimitClassDigestExplainBundleDiffInputs(cfg *config.Config, diffProfileNames []string, explicitBundles []string, explicitFields []string) ([]string, []string, []string, map[string]string, map[string]string, map[string][]string, map[string][]string, map[string][]config.LimitClassDigestAssertionGroup, map[string][]config.LimitClassDigestAssertionGroup, string, string, bool) {
	bundleNames := make([]string, 0)
	fields := make([]string, 0)
	allowedChangedFields := make([]string, 0)
	expectedFromValues := map[string]string{}
	expectedToValues := map[string]string{}
	assertFromRules := map[string][]string{}
	assertToRules := map[string][]string{}
	assertFromGroups := map[string][]config.LimitClassDigestAssertionGroup{}
	assertToGroups := map[string][]config.LimitClassDigestAssertionGroup{}
	expectedFromRole := ""
	expectedToRole := ""
	seenBundles := map[string]struct{}{}
	seenFields := map[string]struct{}{}
	seenAllowed := map[string]struct{}{}
	for _, profileName := range diffProfileNames {
		profile, ok := cfg.Security.LimitClassDigestExplainDiffProfiles[profileName]
		if !ok {
			return nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", false
		}
		if strings.TrimSpace(profile.FromRole) != "" || strings.TrimSpace(profile.ToRole) != "" {
			if expectedFromRole == "" && expectedToRole == "" {
				expectedFromRole = strings.TrimSpace(profile.FromRole)
				expectedToRole = strings.TrimSpace(profile.ToRole)
			} else if expectedFromRole != strings.TrimSpace(profile.FromRole) || expectedToRole != strings.TrimSpace(profile.ToRole) {
				return nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", false
			}
		}
		for _, bundleName := range profile.Bundles {
			resolved := strings.TrimSpace(bundleName)
			if resolved == "" {
				continue
			}
			if _, ok := seenBundles[resolved]; ok {
				continue
			}
			seenBundles[resolved] = struct{}{}
			bundleNames = append(bundleNames, resolved)
		}
		for _, field := range profile.Fields {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			if _, ok := seenFields[resolved]; ok {
				continue
			}
			seenFields[resolved] = struct{}{}
			fields = append(fields, resolved)
		}
		for _, field := range profile.AllowedChangedFields {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			if _, ok := seenAllowed[resolved]; ok {
				continue
			}
			seenAllowed[resolved] = struct{}{}
			allowedChangedFields = append(allowedChangedFields, resolved)
		}
		for field, expected := range profile.ExpectedFromValues {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			expectedFromValues[resolved] = expected
		}
		for field, expected := range profile.ExpectedToValues {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			expectedToValues[resolved] = expected
		}
		for field, presetNames := range profile.AssertFromPresets {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			for _, presetName := range presetNames {
				resolvedPreset := strings.TrimSpace(presetName)
				if resolvedPreset == "" {
					continue
				}
				preset, ok := resolveLimitClassDigestAssertionPreset(cfg.Security.LimitClassDigestAssertionPresets, resolvedPreset, map[string]bool{})
				if !ok {
					return nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", false
				}
				assertFromRules[resolved] = append(assertFromRules[resolved], preset.Rules...)
				assertFromGroups[resolved] = append(assertFromGroups[resolved], preset.Groups...)
			}
		}
		for field, presetNames := range profile.AssertToPresets {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			for _, presetName := range presetNames {
				resolvedPreset := strings.TrimSpace(presetName)
				if resolvedPreset == "" {
					continue
				}
				preset, ok := resolveLimitClassDigestAssertionPreset(cfg.Security.LimitClassDigestAssertionPresets, resolvedPreset, map[string]bool{})
				if !ok {
					return nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", false
				}
				assertToRules[resolved] = append(assertToRules[resolved], preset.Rules...)
				assertToGroups[resolved] = append(assertToGroups[resolved], preset.Groups...)
			}
		}
		for field, rules := range profile.AssertFromRules {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			for _, rule := range rules {
				trimmedRule := strings.TrimSpace(rule)
				if trimmedRule == "" {
					continue
				}
				assertFromRules[resolved] = append(assertFromRules[resolved], trimmedRule)
			}
		}
		for field, rules := range profile.AssertToRules {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			for _, rule := range rules {
				trimmedRule := strings.TrimSpace(rule)
				if trimmedRule == "" {
					continue
				}
				assertToRules[resolved] = append(assertToRules[resolved], trimmedRule)
			}
		}
		for field, groups := range profile.AssertFromGroups {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			assertFromGroups[resolved] = append(assertFromGroups[resolved], groups...)
		}
		for field, groups := range profile.AssertToGroups {
			resolved := strings.TrimSpace(field)
			if resolved == "" {
				continue
			}
			assertToGroups[resolved] = append(assertToGroups[resolved], groups...)
		}
	}
	for _, bundleName := range normalizeLimitClassDigestExplainFields(explicitBundles) {
		if _, ok := seenBundles[bundleName]; ok {
			continue
		}
		seenBundles[bundleName] = struct{}{}
		bundleNames = append(bundleNames, bundleName)
	}
	resolvedFields, ok := resolveLimitClassDigestExplainFields(cfg, bundleNames, explicitFields)
	if !ok {
		return nil, nil, nil, nil, nil, nil, nil, nil, nil, "", "", false
	}
	for _, field := range resolvedFields {
		if _, ok := seenFields[field]; ok {
			continue
		}
		seenFields[field] = struct{}{}
		fields = append(fields, field)
	}
	return bundleNames, fields, allowedChangedFields, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups, expectedFromRole, expectedToRole, true
}

func resolveLimitClassDigestAssertionPreset(presets map[string]config.LimitClassDigestAssertionPreset, name string, visiting map[string]bool) (config.LimitClassDigestAssertionPreset, bool) {
	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" {
		return config.LimitClassDigestAssertionPreset{}, false
	}
	if visiting[resolvedName] {
		return config.LimitClassDigestAssertionPreset{}, false
	}
	preset, ok := presets[resolvedName]
	if !ok {
		return config.LimitClassDigestAssertionPreset{}, false
	}
	visiting[resolvedName] = true
	merged := config.LimitClassDigestAssertionPreset{}
	for _, parentName := range preset.PresetChain {
		parent, ok := resolveLimitClassDigestAssertionPreset(presets, parentName, visiting)
		if !ok {
			return config.LimitClassDigestAssertionPreset{}, false
		}
		merged.Rules = append(merged.Rules, parent.Rules...)
		merged.Groups = append(merged.Groups, parent.Groups...)
	}
	delete(visiting, resolvedName)
	merged.Rules = append(merged.Rules, preset.Rules...)
	merged.Groups = append(merged.Groups, preset.Groups...)
	return merged, true
}
