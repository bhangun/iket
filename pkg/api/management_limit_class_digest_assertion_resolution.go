package api

import (
	"reflect"
	"sort"
	"strings"
	"github.com/bhangun/iket/pkg/config"
)

func inspectLimitClassDigestTarget(cfg *config.Config, webhookName string, profileName string) (limitClassDigestProfileInspection, bool) {
	if strings.TrimSpace(webhookName) != "" {
		return inspectLimitClassDigestProfile(cfg, webhookName)
	}
	if strings.TrimSpace(profileName) != "" {
		return inspectLimitClassDigestNamedProfile(cfg, profileName)
	}
	return limitClassDigestProfileInspection{}, false
}

func inspectLimitClassDigestAssertionPreset(cfg *config.Config, presetName string) (limitClassDigestAssertionPresetInspection, bool) {
	resolvedPreset, ok := resolveLimitClassDigestAssertionPreset(cfg.Security.LimitClassDigestAssertionPresets, presetName, map[string]bool{})
	if !ok {
		return limitClassDigestAssertionPresetInspection{}, false
	}
	appliedNames := make([]string, 0)
	visited := map[string]bool{}
	collectLimitClassDigestAssertionPresetOrder(cfg.Security.LimitClassDigestAssertionPresets, presetName, visited, &appliedNames)
	appliedPresets := make([]map[string]interface{}, 0, len(appliedNames))
	ruleSources := make([]string, 0)
	groupSources := make([]string, 0)
	for _, name := range appliedNames {
		preset := cfg.Security.LimitClassDigestAssertionPresets[name]
		appliedPresets = append(appliedPresets, map[string]interface{}{
			"name":        name,
			"presetChain": append([]string(nil), preset.PresetChain...),
			"rules":       append([]string(nil), preset.Rules...),
			"groups":      preset.Groups,
		})
		for range preset.Rules {
			ruleSources = append(ruleSources, "preset:"+name)
		}
		for range preset.Groups {
			groupSources = append(groupSources, "preset:"+name)
		}
	}
	availablePresets := make([]string, 0, len(cfg.Security.LimitClassDigestAssertionPresets))
	for name := range cfg.Security.LimitClassDigestAssertionPresets {
		availablePresets = append(availablePresets, name)
	}
	sort.Strings(availablePresets)
	return limitClassDigestAssertionPresetInspection{
		PresetName:       presetName,
		PresetChain:      append([]string(nil), cfg.Security.LimitClassDigestAssertionPresets[presetName].PresetChain...),
		AppliedPresets:   appliedPresets,
		EffectivePreset:  map[string]interface{}{"rules": resolvedPreset.Rules, "groups": resolvedPreset.Groups},
		RuleSources:      ruleSources,
		GroupSources:     groupSources,
		AvailablePresets: availablePresets,
	}, true
}

func collectLimitClassDigestAssertionGroupPresetOrder(presets map[string]config.LimitClassDigestAssertionGroupPreset, name string, visited map[string]bool, ordered *[]string) {
	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" || visited[resolvedName] {
		return
	}
	preset, ok := presets[resolvedName]
	if !ok {
		return
	}
	visited[resolvedName] = true
	for _, parent := range preset.PresetChain {
		collectLimitClassDigestAssertionGroupPresetOrder(presets, parent, visited, ordered)
	}
	*ordered = append(*ordered, resolvedName)
}

func inspectLimitClassDigestAssertionGroupPreset(cfg *config.Config, presetName string) (limitClassDigestAssertionGroupPresetInspection, bool) {
	resolvedPreset, ok := resolveLimitClassDigestAssertionGroupPreset(cfg.Security.LimitClassDigestAssertionGroupPresets, presetName, map[string]bool{})
	if !ok {
		return limitClassDigestAssertionGroupPresetInspection{}, false
	}
	appliedNames := make([]string, 0)
	visited := map[string]bool{}
	collectLimitClassDigestAssertionGroupPresetOrder(cfg.Security.LimitClassDigestAssertionGroupPresets, presetName, visited, &appliedNames)
	appliedPresets := make([]map[string]interface{}, 0, len(appliedNames))
	groupSources := make([]string, 0)
	for _, name := range appliedNames {
		preset := cfg.Security.LimitClassDigestAssertionGroupPresets[name]
		appliedPresets = append(appliedPresets, map[string]interface{}{
			"name":        name,
			"presetChain": append([]string(nil), preset.PresetChain...),
			"groups":      preset.Groups,
		})
		for range preset.Groups {
			groupSources = append(groupSources, "preset:"+name)
		}
	}
	availablePresets := make([]string, 0, len(cfg.Security.LimitClassDigestAssertionGroupPresets))
	for name := range cfg.Security.LimitClassDigestAssertionGroupPresets {
		availablePresets = append(availablePresets, name)
	}
	sort.Strings(availablePresets)
	return limitClassDigestAssertionGroupPresetInspection{
		PresetName:       presetName,
		PresetChain:      append([]string(nil), cfg.Security.LimitClassDigestAssertionGroupPresets[presetName].PresetChain...),
		AppliedPresets:   appliedPresets,
		EffectivePreset:  map[string]interface{}{"groups": resolvedPreset.Groups},
		GroupSources:     groupSources,
		AvailablePresets: availablePresets,
	}, true
}

func explainLimitClassDigestAssertionGroupPreset(cfg *config.Config, presetName string) (limitClassDigestAssertionGroupPresetExplanation, bool) {
	inspection, ok := inspectLimitClassDigestAssertionGroupPreset(cfg, presetName)
	if !ok {
		return limitClassDigestAssertionGroupPresetExplanation{}, false
	}
	stages := make([]limitClassDigestProfileExplainStage, 0, len(inspection.AppliedPresets))
	var previousValue interface{}
	for _, applied := range inspection.AppliedPresets {
		name, _ := applied["name"].(string)
		value := applied["groups"]
		changed := !reflect.DeepEqual(previousValue, value)
		stages = append(stages, limitClassDigestProfileExplainStage{
			Stage:   "preset:" + name,
			Source:  "preset:" + name,
			Value:   value,
			Changed: changed,
		})
		previousValue = value
	}
	return limitClassDigestAssertionGroupPresetExplanation{
		Inspection: inspection,
		Kind:       "groups",
		FinalValue: inspection.EffectivePreset["groups"],
		Stages:     stages,
	}, true
}

func resolveLimitClassDigestAssertionGroupPresetExplainBundlePresets(cfg *config.Config, bundleNames []string, explicitPresets []string) ([]string, bool) {
	if cfg == nil {
		return nil, false
	}
	presets := make([]string, 0)
	seen := map[string]struct{}{}
	for _, bundleName := range bundleNames {
		bundle, ok := cfg.Security.LimitClassDigestAssertionGroupPresetExplainBundles[bundleName]
		if !ok {
			return nil, false
		}
		for _, presetName := range bundle.Presets {
			resolvedName := strings.TrimSpace(presetName)
			if resolvedName == "" {
				continue
			}
			if _, ok := seen[resolvedName]; ok {
				continue
			}
			seen[resolvedName] = struct{}{}
			presets = append(presets, resolvedName)
		}
	}
	for _, presetName := range normalizeLimitClassDigestExplainFields(explicitPresets) {
		resolvedName := strings.TrimSpace(presetName)
		if resolvedName == "" {
			continue
		}
		if _, ok := cfg.Security.LimitClassDigestAssertionGroupPresets[resolvedName]; !ok {
			return nil, false
		}
		if _, ok := seen[resolvedName]; ok {
			continue
		}
		seen[resolvedName] = struct{}{}
		presets = append(presets, resolvedName)
	}
	return presets, true
}

func explainLimitClassDigestAssertionGroupPresetBundle(cfg *config.Config, bundleNames []string, presetNames []string) (limitClassDigestAssertionGroupPresetExplanationBundle, bool) {
	explanations := make(map[string]limitClassDigestAssertionGroupPresetExplanation, len(presetNames))
	for _, presetName := range presetNames {
		explanation, ok := explainLimitClassDigestAssertionGroupPreset(cfg, presetName)
		if !ok {
			return limitClassDigestAssertionGroupPresetExplanationBundle{}, false
		}
		explanations[presetName] = explanation
	}
	return limitClassDigestAssertionGroupPresetExplanationBundle{
		Bundles:      append([]string(nil), bundleNames...),
		Presets:      append([]string(nil), presetNames...),
		Explanations: explanations,
	}, true
}

func explainLimitClassDigestAssertionGroupPresetBundleDiff(cfg *config.Config, fromBundleNames []string, fromPresetNames []string, toBundleNames []string, toPresetNames []string) (limitClassDigestAssertionGroupPresetExplanationBundleDiff, bool) {
	fromBundle, ok := explainLimitClassDigestAssertionGroupPresetBundle(cfg, fromBundleNames, fromPresetNames)
	if !ok {
		return limitClassDigestAssertionGroupPresetExplanationBundleDiff{}, false
	}
	toBundle, ok := explainLimitClassDigestAssertionGroupPresetBundle(cfg, toBundleNames, toPresetNames)
	if !ok {
		return limitClassDigestAssertionGroupPresetExplanationBundleDiff{}, false
	}
	seen := map[string]struct{}{}
	presets := make([]string, 0, len(fromBundle.Presets)+len(toBundle.Presets))
	for _, name := range fromBundle.Presets {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		presets = append(presets, name)
	}
	for _, name := range toBundle.Presets {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		presets = append(presets, name)
	}
	presetDiffs := make(map[string]limitClassDigestAssertionGroupPresetExplanationDiff, len(presets))
	changedPresets := make([]string, 0)
	for _, name := range presets {
		fromExplanation, fromOK := fromBundle.Explanations[name]
		toExplanation, toOK := toBundle.Explanations[name]
		if !fromOK {
			fromExplanation = limitClassDigestAssertionGroupPresetExplanation{Kind: "groups"}
		}
		if !toOK {
			toExplanation = limitClassDigestAssertionGroupPresetExplanation{Kind: "groups"}
		}
		diff := buildLimitClassDigestAssertionGroupPresetExplanationDiff(fromExplanation, toExplanation)
		presetDiffs[name] = diff
		if diff.FinalChanged {
			changedPresets = append(changedPresets, name)
		}
	}
	return limitClassDigestAssertionGroupPresetExplanationBundleDiff{
		Bundles:        append(append([]string(nil), fromBundleNames...), toBundleNames...),
		Presets:        presets,
		PresetDiffs:    presetDiffs,
		ChangedPresets: changedPresets,
	}, true
}

func explainLimitClassDigestAssertionPreset(cfg *config.Config, presetName string, kind string) (limitClassDigestAssertionPresetExplanation, bool) {
	inspection, ok := inspectLimitClassDigestAssertionPreset(cfg, presetName)
	if !ok {
		return limitClassDigestAssertionPresetExplanation{}, false
	}
	resolvedKind := strings.ToLower(strings.TrimSpace(kind))
	if resolvedKind != "rules" && resolvedKind != "groups" {
		return limitClassDigestAssertionPresetExplanation{}, false
	}
	stages := make([]limitClassDigestProfileExplainStage, 0, len(inspection.AppliedPresets))
	var previousValue interface{}
	for _, applied := range inspection.AppliedPresets {
		name, _ := applied["name"].(string)
		var value interface{}
		if resolvedKind == "rules" {
			value = applied["rules"]
		} else {
			value = applied["groups"]
		}
		changed := !reflect.DeepEqual(previousValue, value)
		stages = append(stages, limitClassDigestProfileExplainStage{
			Stage:   "preset:" + name,
			Source:  "preset:" + name,
			Value:   value,
			Changed: changed,
		})
		previousValue = value
	}
	finalValue := inspection.EffectivePreset[resolvedKind]
	return limitClassDigestAssertionPresetExplanation{
		Inspection: inspection,
		Kind:       resolvedKind,
		FinalValue: finalValue,
		Stages:     stages,
	}, true
}

func explainLimitClassDigestAssertionPresetKinds(cfg *config.Config, presetName string, kinds []string) (limitClassDigestAssertionPresetExplanationBundle, bool) {
	inspection, ok := inspectLimitClassDigestAssertionPreset(cfg, presetName)
	if !ok {
		return limitClassDigestAssertionPresetExplanationBundle{}, false
	}
	resolvedKinds := normalizeLimitClassDigestExplainFields(kinds)
	explanations := make(map[string]limitClassDigestAssertionPresetExplanation, len(resolvedKinds))
	for _, kind := range resolvedKinds {
		explanation, ok := explainLimitClassDigestAssertionPreset(cfg, presetName, kind)
		if !ok {
			return limitClassDigestAssertionPresetExplanationBundle{}, false
		}
		explanations[kind] = explanation
	}
	return limitClassDigestAssertionPresetExplanationBundle{
		Inspection:   inspection,
		Kinds:        resolvedKinds,
		Explanations: explanations,
	}, true
}

func explainLimitClassDigestAssertionPresetKindBundleDiff(cfg *config.Config, fromPreset string, toPreset string, diffProfileNames []string, bundleNames []string, kinds []string, allowedChangedKinds []string, expectedFromValues map[string]string, expectedToValues map[string]string, assertFromRules map[string][]string, assertToRules map[string][]string, assertFromGroups map[string][]config.LimitClassDigestAssertionGroup, assertToGroups map[string][]config.LimitClassDigestAssertionGroup) (limitClassDigestAssertionPresetExplanationBundleDiff, bool) {
	fromBundle, ok := explainLimitClassDigestAssertionPresetKinds(cfg, fromPreset, kinds)
	if !ok {
		return limitClassDigestAssertionPresetExplanationBundleDiff{}, false
	}
	toBundle, ok := explainLimitClassDigestAssertionPresetKinds(cfg, toPreset, kinds)
	if !ok {
		return limitClassDigestAssertionPresetExplanationBundleDiff{}, false
	}
	kindDiffs := make(map[string]limitClassDigestAssertionPresetExplanationDiff, len(kinds))
	changedKinds := make([]string, 0)
	allowed := map[string]struct{}{}
	for _, kind := range allowedChangedKinds {
		allowed[kind] = struct{}{}
	}
	unexpectedChangedKinds := make([]string, 0)
	assertionFailures := make([]limitClassDigestProfileAssertionFailure, 0)
	for _, kind := range kinds {
		diff := buildLimitClassDigestAssertionPresetExplanationDiff(fromBundle.Explanations[kind], toBundle.Explanations[kind])
		kindDiffs[kind] = diff
		if expected, ok := expectedFromValues[kind]; ok {
			expectedValue := parseLimitClassDigestExpectedValue(expected)
			if !reflect.DeepEqual(expectedValue, fromBundle.Explanations[kind].FinalValue) {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side:     "from",
					Field:    kind,
					Expected: expectedValue,
					Actual:   fromBundle.Explanations[kind].FinalValue,
				})
			}
		}
		if expected, ok := expectedToValues[kind]; ok {
			expectedValue := parseLimitClassDigestExpectedValue(expected)
			if !reflect.DeepEqual(expectedValue, toBundle.Explanations[kind].FinalValue) {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side:     "to",
					Field:    kind,
					Expected: expectedValue,
					Actual:   toBundle.Explanations[kind].FinalValue,
				})
			}
		}
		for _, rule := range assertFromRules[kind] {
			if expectedValue, actualValue, passed := evaluateLimitClassDigestAssertionRule(rule, fromBundle.Explanations[kind].FinalValue); !passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "from", Field: kind, Rule: rule, Expected: expectedValue, Actual: actualValue,
				})
			}
		}
		for _, rule := range assertToRules[kind] {
			if expectedValue, actualValue, passed := evaluateLimitClassDigestAssertionRule(rule, toBundle.Explanations[kind].FinalValue); !passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "to", Field: kind, Rule: rule, Expected: expectedValue, Actual: actualValue,
				})
			}
		}
		for _, group := range assertFromGroups[kind] {
			result := evaluateLimitClassDigestAssertionGroup(group, fromBundle.Explanations[kind].FinalValue)
			if !result.Passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "from", Field: kind, Rule: formatLimitClassDigestAssertionGroup(group), Expected: result.Expected, Actual: result.Actual,
				})
			}
		}
		for _, group := range assertToGroups[kind] {
			result := evaluateLimitClassDigestAssertionGroup(group, toBundle.Explanations[kind].FinalValue)
			if !result.Passed {
				assertionFailures = append(assertionFailures, limitClassDigestProfileAssertionFailure{
					Side: "to", Field: kind, Rule: formatLimitClassDigestAssertionGroup(group), Expected: result.Expected, Actual: result.Actual,
				})
			}
		}
		if diff.FinalChanged {
			changedKinds = append(changedKinds, kind)
			if len(allowed) > 0 {
				if _, ok := allowed[kind]; !ok {
					unexpectedChangedKinds = append(unexpectedChangedKinds, kind)
				}
			}
		}
	}
	return limitClassDigestAssertionPresetExplanationBundleDiff{
		Bundles:                append([]string(nil), bundleNames...),
		DiffProfiles:           append([]string(nil), diffProfileNames...),
		Kinds:                  append([]string(nil), kinds...),
		From:                   fromBundle.Inspection,
		To:                     toBundle.Inspection,
		KindDiffs:              kindDiffs,
		ChangedKinds:           changedKinds,
		UnexpectedChangedKinds: unexpectedChangedKinds,
		AssertionFailures:      assertionFailures,
	}, true
}

func resolveLimitClassDigestAssertionExplainKinds(cfg *config.Config, bundleNames []string, explicitKinds []string) ([]string, bool) {
	if cfg == nil {
		return nil, false
	}
	kinds := make([]string, 0)
	seen := map[string]struct{}{}
	for _, bundleName := range bundleNames {
		bundle, ok := cfg.Security.LimitClassDigestAssertionExplainBundles[bundleName]
		if !ok {
			return nil, false
		}
		for _, kind := range bundle.Kinds {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			if _, ok := seen[resolvedKind]; ok {
				continue
			}
			seen[resolvedKind] = struct{}{}
			kinds = append(kinds, resolvedKind)
		}
	}
	for _, kind := range normalizeLimitClassDigestExplainFields(explicitKinds) {
		resolvedKind := strings.ToLower(strings.TrimSpace(kind))
		if resolvedKind == "" {
			continue
		}
		if _, ok := seen[resolvedKind]; ok {
			continue
		}
		seen[resolvedKind] = struct{}{}
		kinds = append(kinds, resolvedKind)
	}
	return kinds, true
}

func resolveLimitClassDigestAssertionExplainBundleDiffInputs(cfg *config.Config, diffProfileNames []string, explicitBundles []string, explicitKinds []string) ([]string, []string, []string, map[string]string, map[string]string, map[string][]string, map[string][]string, map[string][]config.LimitClassDigestAssertionGroup, map[string][]config.LimitClassDigestAssertionGroup, bool) {
	bundleNames := make([]string, 0)
	seenBundles := map[string]struct{}{}
	kinds := make([]string, 0)
	seenKinds := map[string]struct{}{}
	allowedChangedKinds := make([]string, 0)
	seenAllowedKinds := map[string]struct{}{}
	expectedFromValues := map[string]string{}
	expectedToValues := map[string]string{}
	assertFromRules := map[string][]string{}
	assertToRules := map[string][]string{}
	assertFromGroups := map[string][]config.LimitClassDigestAssertionGroup{}
	assertToGroups := map[string][]config.LimitClassDigestAssertionGroup{}

	for _, profileName := range diffProfileNames {
		profile, ok := cfg.Security.LimitClassDigestAssertionExplainDiffProfiles[profileName]
		if !ok {
			return nil, nil, nil, nil, nil, nil, nil, nil, nil, false
		}
		for _, bundleName := range normalizeLimitClassDigestExplainFields(profile.Bundles) {
			if _, ok := seenBundles[bundleName]; ok {
				continue
			}
			seenBundles[bundleName] = struct{}{}
			bundleNames = append(bundleNames, bundleName)
		}
		for _, kind := range normalizeLimitClassDigestExplainFields(profile.Kinds) {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if _, ok := seenKinds[resolvedKind]; ok {
				continue
			}
			seenKinds[resolvedKind] = struct{}{}
			kinds = append(kinds, resolvedKind)
		}
		for _, kind := range normalizeLimitClassDigestExplainFields(profile.AllowedChangedKinds) {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if _, ok := seenAllowedKinds[resolvedKind]; ok {
				continue
			}
			seenAllowedKinds[resolvedKind] = struct{}{}
			allowedChangedKinds = append(allowedChangedKinds, resolvedKind)
		}
		for kind, expected := range profile.ExpectedFromValues {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			expectedFromValues[resolvedKind] = expected
		}
		for kind, expected := range profile.ExpectedToValues {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			expectedToValues[resolvedKind] = expected
		}
		for kind, presetNames := range profile.AssertFromGroupPresets {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			for _, presetName := range presetNames {
				resolvedPreset := strings.TrimSpace(presetName)
				if resolvedPreset == "" {
					continue
				}
				preset, ok := resolveLimitClassDigestAssertionGroupPreset(cfg.Security.LimitClassDigestAssertionGroupPresets, resolvedPreset, map[string]bool{})
				if !ok {
					return nil, nil, nil, nil, nil, nil, nil, nil, nil, false
				}
				assertFromGroups[resolvedKind] = append(assertFromGroups[resolvedKind], preset.Groups...)
			}
		}
		for kind, presetNames := range profile.AssertToGroupPresets {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			for _, presetName := range presetNames {
				resolvedPreset := strings.TrimSpace(presetName)
				if resolvedPreset == "" {
					continue
				}
				preset, ok := resolveLimitClassDigestAssertionGroupPreset(cfg.Security.LimitClassDigestAssertionGroupPresets, resolvedPreset, map[string]bool{})
				if !ok {
					return nil, nil, nil, nil, nil, nil, nil, nil, nil, false
				}
				assertToGroups[resolvedKind] = append(assertToGroups[resolvedKind], preset.Groups...)
			}
		}
		for kind, rules := range profile.AssertFromRules {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			for _, rule := range rules {
				trimmedRule := strings.TrimSpace(rule)
				if trimmedRule == "" {
					continue
				}
				assertFromRules[resolvedKind] = append(assertFromRules[resolvedKind], trimmedRule)
			}
		}
		for kind, rules := range profile.AssertToRules {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			for _, rule := range rules {
				trimmedRule := strings.TrimSpace(rule)
				if trimmedRule == "" {
					continue
				}
				assertToRules[resolvedKind] = append(assertToRules[resolvedKind], trimmedRule)
			}
		}
		for kind, groups := range profile.AssertFromGroups {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			assertFromGroups[resolvedKind] = append(assertFromGroups[resolvedKind], groups...)
		}
		for kind, groups := range profile.AssertToGroups {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				continue
			}
			assertToGroups[resolvedKind] = append(assertToGroups[resolvedKind], groups...)
		}
	}
	for _, bundleName := range normalizeLimitClassDigestExplainFields(explicitBundles) {
		if _, ok := seenBundles[bundleName]; ok {
			continue
		}
		seenBundles[bundleName] = struct{}{}
		bundleNames = append(bundleNames, bundleName)
	}
	resolvedKinds, ok := resolveLimitClassDigestAssertionExplainKinds(cfg, bundleNames, append(kinds, explicitKinds...))
	if !ok {
		return nil, nil, nil, nil, nil, nil, nil, nil, nil, false
	}
	return bundleNames, resolvedKinds, allowedChangedKinds, expectedFromValues, expectedToValues, assertFromRules, assertToRules, assertFromGroups, assertToGroups, true
}

func resolveLimitClassDigestAssertionGroupPreset(presets map[string]config.LimitClassDigestAssertionGroupPreset, name string, visiting map[string]bool) (config.LimitClassDigestAssertionGroupPreset, bool) {
	resolvedName := strings.TrimSpace(name)
	preset, ok := presets[resolvedName]
	if !ok {
		return config.LimitClassDigestAssertionGroupPreset{}, false
	}
	if visiting[resolvedName] {
		return config.LimitClassDigestAssertionGroupPreset{}, false
	}
	visiting[resolvedName] = true
	merged := config.LimitClassDigestAssertionGroupPreset{}
	for _, parentName := range preset.PresetChain {
		parent, ok := resolveLimitClassDigestAssertionGroupPreset(presets, parentName, visiting)
		if !ok {
			return config.LimitClassDigestAssertionGroupPreset{}, false
		}
		merged.Groups = append(merged.Groups, parent.Groups...)
	}
	delete(visiting, resolvedName)
	merged.PresetChain = append(merged.PresetChain, preset.PresetChain...)
	merged.Groups = append(merged.Groups, preset.Groups...)
	return merged, true
}

func collectLimitClassDigestAssertionPresetOrder(presets map[string]config.LimitClassDigestAssertionPreset, name string, visited map[string]bool, ordered *[]string) {
	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" || visited[resolvedName] {
		return
	}
	preset, ok := presets[resolvedName]
	if !ok {
		return
	}
	visited[resolvedName] = true
	for _, parent := range preset.PresetChain {
		collectLimitClassDigestAssertionPresetOrder(presets, parent, visited, ordered)
	}
	*ordered = append(*ordered, resolvedName)
}

func hasExactlyOneLimitClassDigestTarget(webhookName string, profileName string) bool {
	return (strings.TrimSpace(webhookName) == "") != (strings.TrimSpace(profileName) == "")
}
