package config

import (
	"fmt"
	"strings"
	"time"
	"github.com/bhangun/iket/pkg/core/errors"
)

func validateSecurityMutationPolicy(cfg *Config) error {
	if cfg.Security.MutationPolicy.RequireNoteForHighImpact && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring notes for high-impact actions")
	}
	if cfg.Security.MutationPolicy.RequireChangeRefForHighImpact && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring change references for high-impact actions")
	}
	if cfg.Security.MutationPolicy.RequireDifferentReviewerForProposals && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring different proposal reviewers")
	}
	if cfg.Security.MutationPolicy.RequireNotBeforeForHighImpactProposals && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring proposal schedule windows")
	}
	if cfg.Security.MutationPolicy.RequireVerificationForPromotedHighImpactProposals && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring promoted proposal verification")
	}
	if cfg.Security.MutationPolicy.RequireShadowEvaluationForPromotedHighImpactProposals && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring promoted proposal shadow evaluation")
	}
	if cfg.Security.MutationPolicy.MinShadowHealthyVerificationsForPromotedHighImpactProposals < 0 {
		return errors.NewValidationError("security.mutationPolicy.minShadowHealthyVerificationsForPromotedHighImpactProposals", "minimum shadow healthy verifications must be zero or greater")
	}
	if cfg.Security.MutationPolicy.MinShadowHealthyVerificationsForPromotedHighImpactProposals > 0 && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring a shadow verification streak")
	}
	if strings.TrimSpace(cfg.Security.MutationPolicy.MaxProposalAge) != "" && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before limiting proposal age")
	}
	if strings.TrimSpace(cfg.Security.MutationPolicy.MaxApprovalAge) != "" && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before limiting approval age")
	}
	if len(cfg.Security.MutationPolicy.BlockedApplyWindows) > 0 && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before configuring blocked apply windows")
	}
	if cfg.Security.MutationPolicy.MinApproversForHighImpactProposals < 0 {
		return errors.NewValidationError("security.mutationPolicy.minApproversForHighImpactProposals", "minimum approvers must be zero or greater")
	}
	if cfg.Security.MutationPolicy.MinApproversForHighImpactProposals > 0 && !cfg.Security.MutationPolicy.Enabled {
		return errors.NewValidationError("security.mutationPolicy.enabled", "mutation policy must be enabled before requiring proposal approvers")
	}
	if strings.TrimSpace(cfg.Security.MutationPolicy.MaxProposalAge) != "" {
		if _, err := time.ParseDuration(strings.TrimSpace(cfg.Security.MutationPolicy.MaxProposalAge)); err != nil {
			return errors.NewValidationError("security.mutationPolicy.maxProposalAge", "max proposal age must use a valid duration format")
		}
	}
	if strings.TrimSpace(cfg.Security.MutationPolicy.MaxApprovalAge) != "" {
		if _, err := time.ParseDuration(strings.TrimSpace(cfg.Security.MutationPolicy.MaxApprovalAge)); err != nil {
			return errors.NewValidationError("security.mutationPolicy.maxApprovalAge", "max approval age must use a valid duration format")
		}
	}
	for _, scope := range cfg.Security.MutationPolicy.EnforcedScopes {
		switch strings.ToLower(strings.TrimSpace(scope)) {
		case "", "all", "config", "services", "routes", "plugins", "clients", "revisions", "high_impact":
		default:
			return errors.NewValidationError("security.mutationPolicy.enforcedScopes", "mutation policy scope must be one of all, config, services, routes, plugins, clients, revisions, or high_impact")
		}
	}
	for i, window := range cfg.Security.MutationPolicy.BlockedApplyWindows {
		if strings.TrimSpace(window.Start) == "" || strings.TrimSpace(window.End) == "" {
			return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d]", i), "blocked apply windows require both start and end times")
		}
		if _, err := time.Parse("15:04", strings.TrimSpace(window.Start)); err != nil {
			return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d].start", i), "start must use HH:MM 24-hour format")
		}
		if _, err := time.Parse("15:04", strings.TrimSpace(window.End)); err != nil {
			return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d].end", i), "end must use HH:MM 24-hour format")
		}
		if strings.TrimSpace(window.Start) == strings.TrimSpace(window.End) {
			return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d]", i), "blocked apply window start and end must differ")
		}
		if tz := strings.TrimSpace(window.Timezone); tz != "" {
			if _, err := time.LoadLocation(tz); err != nil {
				return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d].timezone", i), "timezone must be a valid IANA timezone")
			}
		}
		for _, day := range window.Days {
			if !isKnownPolicyWeekday(day) {
				return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d].days", i), "days must use weekday names such as mon, tue, wed, thu, fri, sat, or sun")
			}
		}
		for _, scope := range window.Scopes {
			switch strings.ToLower(strings.TrimSpace(scope)) {
			case "", "all", "config", "services", "routes", "plugins", "clients", "revisions", "high_impact":
			default:
				return errors.NewValidationError(fmt.Sprintf("security.mutationPolicy.blockedApplyWindows[%d].scopes", i), "blocked apply window scope must be one of all, config, services, routes, plugins, clients, revisions, or high_impact")
			}
		}
	}
	if err := validateProposalQueueUrgencyThresholds("security.mutationPolicy.proposalQueue.defaultUrgency", cfg.Security.MutationPolicy.ProposalQueue.DefaultUrgency); err != nil {
		return err
	}
	for environment, thresholds := range cfg.Security.MutationPolicy.ProposalQueue.EnvironmentUrgency {
		envName := strings.TrimSpace(environment)
		if envName == "" {
			return errors.NewValidationError("security.mutationPolicy.proposalQueue.environmentUrgency", "environment urgency overrides require a non-empty environment key")
		}
		if err := validateProposalQueueUrgencyThresholds(fmt.Sprintf("security.mutationPolicy.proposalQueue.environmentUrgency.%s", envName), thresholds); err != nil {
			return err
		}
	}
	if err := validateProposalQueueNotificationPolicy("security.mutationPolicy.proposalQueue.notifications", cfg.Security.MutationPolicy.ProposalQueue.Notifications); err != nil {
		return err
	}
	if err := validatePolicyAlertNotificationPolicy("security.mutationPolicy.policyAlertNotifications", cfg.Security.MutationPolicy.PolicyAlertNotifications); err != nil {
		return err
	}
	if err := validatePolicyAlertNotificationPolicy("security.mutationPolicy.limitAlertNotifications", cfg.Security.MutationPolicy.LimitAlertNotifications); err != nil {
		return err
	}
	if err := validatePolicyAlertNotificationPolicy("security.mutationPolicy.limitClassAlertNotifications", cfg.Security.MutationPolicy.LimitClassAlertNotifications); err != nil {
		return err
	}
	if err := validatePolicyAlertNotificationPolicy("security.mutationPolicy.limitClassSnoozeNotifications", cfg.Security.MutationPolicy.LimitClassSnoozeNotifications); err != nil {
		return err
	}
	return nil
}
