package config

import (
	"strings"
	"github.com/bhangun/iket/pkg/core/errors"
)

func validateSecurityDigestProfiles(cfg *Config) error {
	for name, bundle := range cfg.Security.LimitClassDigestExplainBundles {
		bundleName := strings.TrimSpace(name)
		if bundleName == "" {
			return errors.NewValidationError("security.limitClassDigestExplainBundles", "limit class digest explain bundles require a non-empty name")
		}
		if len(bundle.Fields) == 0 {
			return errors.NewValidationError("security.limitClassDigestExplainBundles."+bundleName+".fields", "limit class digest explain bundles require at least one field")
		}
		for _, field := range bundle.Fields {
			if strings.TrimSpace(field) == "" {
				return errors.NewValidationError("security.limitClassDigestExplainBundles."+bundleName+".fields", "limit class digest explain bundle fields must not be empty")
			}
		}
	}
	for name, bundle := range cfg.Security.LimitClassDigestAssertionExplainBundles {
		bundleName := strings.TrimSpace(name)
		if bundleName == "" {
			return errors.NewValidationError("security.limitClassDigestAssertionExplainBundles", "limit class digest assertion explain bundles require a non-empty name")
		}
		if len(bundle.Kinds) == 0 {
			return errors.NewValidationError("security.limitClassDigestAssertionExplainBundles."+bundleName+".kinds", "limit class digest assertion explain bundles require at least one kind")
		}
		for _, kind := range bundle.Kinds {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainBundles."+bundleName+".kinds", "limit class digest assertion explain bundle kinds must not be empty")
			}
			if resolvedKind != "rules" && resolvedKind != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainBundles."+bundleName+".kinds", "limit class digest assertion explain bundle kinds must be rules or groups")
			}
		}
	}
	for name, bundle := range cfg.Security.LimitClassDigestAssertionGroupPresetExplainBundles {
		bundleName := strings.TrimSpace(name)
		if bundleName == "" {
			return errors.NewValidationError("security.limitClassDigestAssertionGroupPresetExplainBundles", "limit class digest assertion group preset explain bundles require a non-empty name")
		}
		if len(bundle.Presets) == 0 {
			return errors.NewValidationError("security.limitClassDigestAssertionGroupPresetExplainBundles."+bundleName+".presets", "limit class digest assertion group preset explain bundles require at least one preset")
		}
		for _, presetName := range bundle.Presets {
			resolvedName := strings.TrimSpace(presetName)
			if resolvedName == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionGroupPresetExplainBundles."+bundleName+".presets", "limit class digest assertion group preset explain bundle presets must not be empty")
			}
			if _, ok := cfg.Security.LimitClassDigestAssertionGroupPresets[resolvedName]; !ok {
				return errors.NewValidationError("security.limitClassDigestAssertionGroupPresetExplainBundles."+bundleName+".presets", "limit class digest assertion group preset explain bundle presets must reference defined security.limitClassDigestAssertionGroupPresets entries")
			}
		}
	}
	for name, preset := range cfg.Security.LimitClassDigestAssertionGroupPresets {
		presetName := strings.TrimSpace(name)
		if presetName == "" {
			return errors.NewValidationError("security.limitClassDigestAssertionGroupPresets", "limit class digest assertion group presets require a non-empty name")
		}
		if err := validateLimitClassDigestAssertionGroupPreset("security.limitClassDigestAssertionGroupPresets."+presetName, preset, cfg.Security.LimitClassDigestAssertionGroupPresets); err != nil {
			return err
		}
	}
	for name, profile := range cfg.Security.LimitClassDigestAssertionExplainDiffProfiles {
		profileName := strings.TrimSpace(name)
		if profileName == "" {
			return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles", "limit class digest assertion explain diff profiles require a non-empty name")
		}
		for _, bundleName := range profile.Bundles {
			resolvedName := strings.TrimSpace(bundleName)
			if resolvedName == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".bundles", "limit class digest assertion explain diff profile bundles must not contain empty values")
			}
			if _, ok := cfg.Security.LimitClassDigestAssertionExplainBundles[resolvedName]; !ok {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".bundles", "limit class digest assertion explain diff profile bundles must reference defined security.limitClassDigestAssertionExplainBundles entries")
			}
		}
		for _, kind := range profile.Kinds {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".kinds", "limit class digest assertion explain diff profile kinds must not contain empty values")
			}
			if resolvedKind != "rules" && resolvedKind != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".kinds", "limit class digest assertion explain diff profile kinds must be rules or groups")
			}
		}
		for _, kind := range profile.AllowedChangedKinds {
			resolvedKind := strings.ToLower(strings.TrimSpace(kind))
			if resolvedKind == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".allowedChangedKinds", "limit class digest assertion explain diff profile allowedChangedKinds must not contain empty values")
			}
			if resolvedKind != "rules" && resolvedKind != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".allowedChangedKinds", "limit class digest assertion explain diff profile allowedChangedKinds must be rules or groups")
			}
		}
		for field := range profile.ExpectedFromValues {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".expectedFromValues", "limit class digest assertion explain diff profile expectedFromValues must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".expectedFromValues", "limit class digest assertion explain diff profile expectedFromValues must use rules or groups as keys")
			}
		}
		for field := range profile.ExpectedToValues {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".expectedToValues", "limit class digest assertion explain diff profile expectedToValues must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".expectedToValues", "limit class digest assertion explain diff profile expectedToValues must use rules or groups as keys")
			}
		}
		for field := range profile.AssertFromRules {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromRules", "limit class digest assertion explain diff profile assertFromRules must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromRules", "limit class digest assertion explain diff profile assertFromRules must use rules or groups as keys")
			}
		}
		for field := range profile.AssertToRules {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToRules", "limit class digest assertion explain diff profile assertToRules must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToRules", "limit class digest assertion explain diff profile assertToRules must use rules or groups as keys")
			}
		}
		for field := range profile.AssertFromGroups {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroups", "limit class digest assertion explain diff profile assertFromGroups must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroups", "limit class digest assertion explain diff profile assertFromGroups must use rules or groups as keys")
			}
		}
		for field := range profile.AssertToGroups {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroups", "limit class digest assertion explain diff profile assertToGroups must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroups", "limit class digest assertion explain diff profile assertToGroups must use rules or groups as keys")
			}
		}
		for field := range profile.AssertFromGroupPresets {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroupPresets", "limit class digest assertion explain diff profile assertFromGroupPresets must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroupPresets", "limit class digest assertion explain diff profile assertFromGroupPresets must use rules or groups as keys")
			}
		}
		for field := range profile.AssertToGroupPresets {
			resolvedField := strings.ToLower(strings.TrimSpace(field))
			if resolvedField == "" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroupPresets", "limit class digest assertion explain diff profile assertToGroupPresets must not contain empty kind names")
			}
			if resolvedField != "rules" && resolvedField != "groups" {
				return errors.NewValidationError("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroupPresets", "limit class digest assertion explain diff profile assertToGroupPresets must use rules or groups as keys")
			}
		}
		if err := validateLimitClassDigestAssertionGroupPresetRefs("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroupPresets", profile.AssertFromGroupPresets, cfg.Security.LimitClassDigestAssertionGroupPresets); err != nil {
			return err
		}
		if err := validateLimitClassDigestAssertionGroupPresetRefs("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroupPresets", profile.AssertToGroupPresets, cfg.Security.LimitClassDigestAssertionGroupPresets); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionRules("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromRules", profile.AssertFromRules); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionRules("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToRules", profile.AssertToRules); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionGroups("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertFromGroups", profile.AssertFromGroups); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionGroups("security.limitClassDigestAssertionExplainDiffProfiles."+profileName+".assertToGroups", profile.AssertToGroups); err != nil {
			return err
		}
	}
	for name, profile := range cfg.Security.LimitClassDigestExplainDiffProfiles {
		profileName := strings.TrimSpace(name)
		if profileName == "" {
			return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles", "limit class digest explain diff profiles require a non-empty name")
		}
		if strings.TrimSpace(profile.FromRole) == "" != (strings.TrimSpace(profile.ToRole) == "") {
			return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName, "limit class digest explain diff profiles must define both fromRole and toRole together")
		}
		for _, bundleName := range profile.Bundles {
			resolvedName := strings.TrimSpace(bundleName)
			if resolvedName == "" {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".bundles", "limit class digest explain diff profile bundles must not contain empty values")
			}
			if _, ok := cfg.Security.LimitClassDigestExplainBundles[resolvedName]; !ok {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".bundles", "limit class digest explain diff profile bundles must reference defined security.limitClassDigestExplainBundles entries")
			}
		}
		for _, field := range profile.Fields {
			if strings.TrimSpace(field) == "" {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".fields", "limit class digest explain diff profile fields must not contain empty values")
			}
		}
		for _, field := range profile.AllowedChangedFields {
			if strings.TrimSpace(field) == "" {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".allowedChangedFields", "limit class digest explain diff profile allowedChangedFields must not contain empty values")
			}
		}
		for field := range profile.ExpectedFromValues {
			if strings.TrimSpace(field) == "" {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".expectedFromValues", "limit class digest explain diff profile expectedFromValues must not contain empty field names")
			}
		}
		for field := range profile.ExpectedToValues {
			if strings.TrimSpace(field) == "" {
				return errors.NewValidationError("security.limitClassDigestExplainDiffProfiles."+profileName+".expectedToValues", "limit class digest explain diff profile expectedToValues must not contain empty field names")
			}
		}
		if err := validateLimitClassDigestAssertionPresetRefs("security.limitClassDigestExplainDiffProfiles."+profileName+".assertFromPresets", profile.AssertFromPresets, cfg.Security.LimitClassDigestAssertionPresets); err != nil {
			return err
		}
		if err := validateLimitClassDigestAssertionPresetRefs("security.limitClassDigestExplainDiffProfiles."+profileName+".assertToPresets", profile.AssertToPresets, cfg.Security.LimitClassDigestAssertionPresets); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionRules("security.limitClassDigestExplainDiffProfiles."+profileName+".assertFromRules", profile.AssertFromRules); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionRules("security.limitClassDigestExplainDiffProfiles."+profileName+".assertToRules", profile.AssertToRules); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionGroups("security.limitClassDigestExplainDiffProfiles."+profileName+".assertFromGroups", profile.AssertFromGroups); err != nil {
			return err
		}
		if err := validateLimitClassDigestExplainAssertionGroups("security.limitClassDigestExplainDiffProfiles."+profileName+".assertToGroups", profile.AssertToGroups); err != nil {
			return err
		}
	}
	for name, preset := range cfg.Security.LimitClassDigestAssertionPresets {
		presetName := strings.TrimSpace(name)
		if presetName == "" {
			return errors.NewValidationError("security.limitClassDigestAssertionPresets", "limit class digest assertion presets require a non-empty name")
		}
		if err := validateLimitClassDigestAssertionPreset("security.limitClassDigestAssertionPresets."+presetName, preset, cfg.Security.LimitClassDigestAssertionPresets); err != nil {
			return err
		}
	}
	return nil
}
