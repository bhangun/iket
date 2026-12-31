package config

import (
	"strings"
	"github.com/bhangun/iket/pkg/core/errors"
)

func validateSecurityLimitProfiles(cfg *Config) error {
	for name, classConfig := range cfg.Security.LimitAlertBucketClasses {
		className := strings.TrimSpace(name)
		if className == "" {
			return errors.NewValidationError("security.limitAlertBucketClasses", "limit alert bucket classes require a non-empty name")
		}
		if err := validateLimitAlertBucketClassConfig("security.limitAlertBucketClasses."+className, classConfig); err != nil {
			return err
		}
	}
	for name, preset := range cfg.Security.LimiterClassPresets {
		presetName := strings.TrimSpace(name)
		if presetName == "" {
			return errors.NewValidationError("security.limiterClassPresets", "limiter class presets require a non-empty name")
		}
		if err := validateLimiterClassPolicyPreset("security.limiterClassPresets."+presetName, preset, cfg.Security.LimitAlertBucketClasses); err != nil {
			return err
		}
	}
	for name, preset := range cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets {
		presetName := strings.TrimSpace(name)
		if presetName == "" {
			return errors.NewValidationError("security.limitClassDigestHiddenStrategyPolicyPresets", "limit class digest hidden strategy policy presets require a non-empty name")
		}
		if err := validateLimitClassDigestHiddenStrategyPolicy("security.limitClassDigestHiddenStrategyPolicyPresets."+presetName, &preset); err != nil {
			return err
		}
	}
	for name, profile := range cfg.Security.LimitClassDigestProfiles {
		profileName := strings.TrimSpace(name)
		if profileName == "" {
			return errors.NewValidationError("security.limitClassDigestProfiles", "limit class digest profiles require a non-empty name")
		}
		if err := validateNotificationWebhookLimitAlertFilters("security.limitClassDigestProfiles."+profileName, NotificationWebhook{
			MinLimitAlertSeverity:                                               profile.MinLimitAlertSeverity,
			MinLimitAlertBucketClassPriority:                                    profile.MinLimitAlertBucketClassPriority,
			LimitClassDigestTypes:                                               profile.LimitClassDigestTypes,
			LimitClassDigestSummaryOnlyTypes:                                    profile.LimitClassDigestSummaryOnlyTypes,
			LimitClassDigestMinSeverity:                                         profile.LimitClassDigestMinSeverity,
			LimitClassDigestSeverities:                                          profile.LimitClassDigestSeverities,
			LimitClassDigestMinBucketClassPriority:                              profile.LimitClassDigestMinBucketClassPriority,
			LimitClassDigestMaxBucketClasses:                                    profile.LimitClassDigestMaxBucketClasses,
			LimitClassDigestMinSummarySeverity:                                  profile.LimitClassDigestMinSummarySeverity,
			LimitClassDigestMinSummaryBucketClassPriority:                       profile.LimitClassDigestMinSummaryBucketClassPriority,
			LimitClassDigestSummarySortMode:                                     profile.LimitClassDigestSummarySortMode,
			LimitClassDigestMinSummaryCount:                                     profile.LimitClassDigestMinSummaryCount,
			LimitClassDigestOtherBucketLabel:                                    profile.LimitClassDigestOtherBucketLabel,
			LimitClassDigestOverflowReasons:                                     profile.LimitClassDigestOverflowReasons,
			LimitClassDigestOverflowReasonLabels:                                profile.LimitClassDigestOverflowReasonLabels,
			LimitClassDigestOverflowReasonGroups:                                profile.LimitClassDigestOverflowReasonGroups,
			LimitClassDigestOverflowReasonOrder:                                 profile.LimitClassDigestOverflowReasonOrder,
			LimitClassDigestMaxOverflowReasons:                                  profile.LimitClassDigestMaxOverflowReasons,
			LimitClassDigestTruncatedReasonBucketLabel:                          profile.LimitClassDigestTruncatedReasonBucketLabel,
			LimitClassDigestTruncatedReasonBucketMode:                           profile.LimitClassDigestTruncatedReasonBucketMode,
			LimitClassDigestTruncatedReasonBucketMaxReasons:                     profile.LimitClassDigestTruncatedReasonBucketMaxReasons,
			LimitClassDigestTruncatedReasonBucketReasonOrder:                    profile.LimitClassDigestTruncatedReasonBucketReasonOrder,
			LimitClassDigestTruncatedReasonBucketMinSeverity:                    profile.LimitClassDigestTruncatedReasonBucketMinSeverity,
			LimitClassDigestTruncatedReasonBucketSeverities:                     profile.LimitClassDigestTruncatedReasonBucketSeverities,
			LimitClassDigestTruncatedReasonBucketSortMode:                       profile.LimitClassDigestTruncatedReasonBucketSortMode,
			LimitClassDigestTruncatedReasonBucketDominantReasonStrategy:         profile.LimitClassDigestTruncatedReasonBucketDominantReasonStrategy,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:            profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode:     profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight:   profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight:     profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight:       profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap:      profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap:        profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyItemCap:          profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons:       profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems:         profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:            profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy,
			LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap:       profile.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap:         profile.LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityItemCap:           profile.LimitClassDigestTruncatedReasonBucketExactSeverityItemCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight:    profile.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight:        profile.LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode,
			LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons:        profile.LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons,
			LimitClassDigestTruncatedReasonBucketExactSeverityMinItems:          profile.LimitClassDigestTruncatedReasonBucketExactSeverityMinItems,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain:   profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicy:              profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy,
			LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap:         profile.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap:           profile.LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityItemCap:             profile.LimitClassDigestTruncatedReasonBucketMinSeverityItemCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight:      profile.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight:          profile.LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode,
			LimitClassDigestTruncatedReasonBucketMinSeverityMinReasons:          profile.LimitClassDigestTruncatedReasonBucketMinSeverityMinReasons,
			LimitClassDigestTruncatedReasonBucketMinSeverityMinItems:            profile.LimitClassDigestTruncatedReasonBucketMinSeverityMinItems,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain:    profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy:               profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap:          profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap:            profile.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap:              profile.LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight:       profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight:           profile.LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode,
			LimitClassDigestTruncatedReasonBucketMaxReasonsMinReasons:           profile.LimitClassDigestTruncatedReasonBucketMaxReasonsMinReasons,
			LimitClassDigestTruncatedReasonBucketMaxReasonsMinItems:             profile.LimitClassDigestTruncatedReasonBucketMaxReasonsMinItems,
			LimitClassDigestMaxSummaryBucketClasses:                             profile.LimitClassDigestMaxSummaryBucketClasses,
			LimitAlertTypes:                                                     profile.LimitAlertTypes,
			LimitAlertKeyTypes:                                                  profile.LimitAlertKeyTypes,
			LimitAlertBucketClasses:                                             profile.LimitAlertBucketClasses,
			LimitAlertBucketIDRegex:                                             profile.LimitAlertBucketIDRegex,
			LimitAlertCooldown:                                                  profile.LimitAlertCooldown,
			LimitClassSnoozeExpiryCooldown:                                      profile.LimitClassSnoozeExpiryCooldown,
			LimitClassSnoozeExpiryWithin:                                        profile.LimitClassSnoozeExpiryWithin,
			LimitClassSnoozeExpiryStages:                                        profile.LimitClassSnoozeExpiryStages,
			LimitClassSnoozeEventTypes:                                          profile.LimitClassSnoozeEventTypes,
		}, cfg.Security.LimitAlertBucketClasses, cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets); err != nil {
			return err
		}
	}
	for name, profile := range cfg.Security.LimitAlertProfiles {
		profileName := strings.TrimSpace(name)
		if profileName == "" {
			return errors.NewValidationError("security.limitAlertProfiles", "limit alert profiles require a non-empty name")
		}
		if err := validateNotificationWebhookLimitAlertFilters("security.limitAlertProfiles."+profileName, NotificationWebhook{
			MinLimitAlertSeverity:                                               profile.MinLimitAlertSeverity,
			MinLimitAlertBucketClassPriority:                                    profile.MinLimitAlertBucketClassPriority,
			LimitClassDigestTypes:                                               profile.LimitClassDigestTypes,
			LimitClassDigestSummaryOnlyTypes:                                    profile.LimitClassDigestSummaryOnlyTypes,
			LimitClassDigestMinSeverity:                                         profile.LimitClassDigestMinSeverity,
			LimitClassDigestSeverities:                                          profile.LimitClassDigestSeverities,
			LimitClassDigestMinBucketClassPriority:                              profile.LimitClassDigestMinBucketClassPriority,
			LimitClassDigestMaxBucketClasses:                                    profile.LimitClassDigestMaxBucketClasses,
			LimitClassDigestMinSummarySeverity:                                  profile.LimitClassDigestMinSummarySeverity,
			LimitClassDigestMinSummaryBucketClassPriority:                       profile.LimitClassDigestMinSummaryBucketClassPriority,
			LimitClassDigestSummarySortMode:                                     profile.LimitClassDigestSummarySortMode,
			LimitClassDigestMinSummaryCount:                                     profile.LimitClassDigestMinSummaryCount,
			LimitClassDigestOtherBucketLabel:                                    profile.LimitClassDigestOtherBucketLabel,
			LimitClassDigestOverflowReasons:                                     profile.LimitClassDigestOverflowReasons,
			LimitClassDigestOverflowReasonLabels:                                profile.LimitClassDigestOverflowReasonLabels,
			LimitClassDigestOverflowReasonGroups:                                profile.LimitClassDigestOverflowReasonGroups,
			LimitClassDigestOverflowReasonOrder:                                 profile.LimitClassDigestOverflowReasonOrder,
			LimitClassDigestMaxOverflowReasons:                                  profile.LimitClassDigestMaxOverflowReasons,
			LimitClassDigestTruncatedReasonBucketLabel:                          profile.LimitClassDigestTruncatedReasonBucketLabel,
			LimitClassDigestTruncatedReasonBucketMode:                           profile.LimitClassDigestTruncatedReasonBucketMode,
			LimitClassDigestTruncatedReasonBucketMaxReasons:                     profile.LimitClassDigestTruncatedReasonBucketMaxReasons,
			LimitClassDigestTruncatedReasonBucketReasonOrder:                    profile.LimitClassDigestTruncatedReasonBucketReasonOrder,
			LimitClassDigestTruncatedReasonBucketMinSeverity:                    profile.LimitClassDigestTruncatedReasonBucketMinSeverity,
			LimitClassDigestTruncatedReasonBucketSeverities:                     profile.LimitClassDigestTruncatedReasonBucketSeverities,
			LimitClassDigestTruncatedReasonBucketSortMode:                       profile.LimitClassDigestTruncatedReasonBucketSortMode,
			LimitClassDigestTruncatedReasonBucketDominantReasonStrategy:         profile.LimitClassDigestTruncatedReasonBucketDominantReasonStrategy,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder:            profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyOrder,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode:     profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyDominantMode,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight:   profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight:     profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight:       profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemWeight,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap:      profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyPriorityCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap:        profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyReasonCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyItemCap:          profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyItemCap,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons:       profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinReasons,
			LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems:         profile.LimitClassDigestTruncatedReasonBucketHiddenStrategyMinItems,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain: profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicyPreset,
			LimitClassDigestTruncatedReasonBucketExactSeverityPolicy:            profile.LimitClassDigestTruncatedReasonBucketExactSeverityPolicy,
			LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap:       profile.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap:         profile.LimitClassDigestTruncatedReasonBucketExactSeverityReasonCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityItemCap:           profile.LimitClassDigestTruncatedReasonBucketExactSeverityItemCap,
			LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight:    profile.LimitClassDigestTruncatedReasonBucketExactSeverityPriorityWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityReasonWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight:        profile.LimitClassDigestTruncatedReasonBucketExactSeverityItemWeight,
			LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode:      profile.LimitClassDigestTruncatedReasonBucketExactSeverityDominantMode,
			LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons:        profile.LimitClassDigestTruncatedReasonBucketExactSeverityMinReasons,
			LimitClassDigestTruncatedReasonBucketExactSeverityMinItems:          profile.LimitClassDigestTruncatedReasonBucketExactSeverityMinItems,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain:   profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicyPreset,
			LimitClassDigestTruncatedReasonBucketMinSeverityPolicy:              profile.LimitClassDigestTruncatedReasonBucketMinSeverityPolicy,
			LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap:         profile.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap:           profile.LimitClassDigestTruncatedReasonBucketMinSeverityReasonCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityItemCap:             profile.LimitClassDigestTruncatedReasonBucketMinSeverityItemCap,
			LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight:      profile.LimitClassDigestTruncatedReasonBucketMinSeverityPriorityWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityReasonWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight:          profile.LimitClassDigestTruncatedReasonBucketMinSeverityItemWeight,
			LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode:        profile.LimitClassDigestTruncatedReasonBucketMinSeverityDominantMode,
			LimitClassDigestTruncatedReasonBucketMinSeverityMinReasons:          profile.LimitClassDigestTruncatedReasonBucketMinSeverityMinReasons,
			LimitClassDigestTruncatedReasonBucketMinSeverityMinItems:            profile.LimitClassDigestTruncatedReasonBucketMinSeverityMinItems,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain:    profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPresetChain,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicyPreset,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy:               profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPolicy,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap:          profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap:            profile.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap:              profile.LimitClassDigestTruncatedReasonBucketMaxReasonsItemCap,
			LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight:       profile.LimitClassDigestTruncatedReasonBucketMaxReasonsPriorityWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsReasonWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight:           profile.LimitClassDigestTruncatedReasonBucketMaxReasonsItemWeight,
			LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode:         profile.LimitClassDigestTruncatedReasonBucketMaxReasonsDominantMode,
			LimitClassDigestTruncatedReasonBucketMaxReasonsMinReasons:           profile.LimitClassDigestTruncatedReasonBucketMaxReasonsMinReasons,
			LimitClassDigestTruncatedReasonBucketMaxReasonsMinItems:             profile.LimitClassDigestTruncatedReasonBucketMaxReasonsMinItems,
			LimitClassDigestMaxSummaryBucketClasses:                             profile.LimitClassDigestMaxSummaryBucketClasses,
			LimitAlertTypes:                                                     profile.LimitAlertTypes,
			LimitAlertKeyTypes:                                                  profile.LimitAlertKeyTypes,
			LimitAlertBucketClasses:                                             profile.LimitAlertBucketClasses,
			LimitAlertBucketIDRegex:                                             profile.LimitAlertBucketIDRegex,
			LimitAlertCooldown:                                                  profile.LimitAlertCooldown,
			LimitClassSnoozeExpiryCooldown:                                      profile.LimitClassSnoozeExpiryCooldown,
			LimitClassSnoozeExpiryWithin:                                        profile.LimitClassSnoozeExpiryWithin,
			LimitClassSnoozeExpiryStages:                                        profile.LimitClassSnoozeExpiryStages,
			LimitClassSnoozeEventTypes:                                          profile.LimitClassSnoozeEventTypes,
		}, cfg.Security.LimitAlertBucketClasses, cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets); err != nil {
			return err
		}
	}
	return nil
}
