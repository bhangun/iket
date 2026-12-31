package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
	"github.com/bhangun/iket/pkg/core/errors"
)

func validateSecurityNotifications(cfg *Config) error {
	for i, webhook := range cfg.Security.NotificationWebhooks {
		if strings.TrimSpace(webhook.URL) == "" {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].url", i), "notification webhook url is required")
		}
		parsed, err := url.Parse(strings.TrimSpace(webhook.URL))
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].url", i), "notification webhook url must be a valid absolute http or https URL")
		}
		scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
		if scheme != "http" && scheme != "https" {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].url", i), "notification webhook url must use http or https")
		}
		switch strings.ToLower(strings.TrimSpace(webhook.Format)) {
		case "", "generic", "slack", "teams":
		default:
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].format", i), "notification webhook format must be generic, slack, or teams")
		}
		if strings.TrimSpace(webhook.Timeout) != "" {
			if _, err := time.ParseDuration(strings.TrimSpace(webhook.Timeout)); err != nil {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].timeout", i), "notification webhook timeout must use a valid duration format")
			}
		}
		if webhook.RetryCount < 0 {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].retryCount", i), "notification webhook retryCount must be zero or greater")
		}
		if webhook.MinSLABreachCount < 0 {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].minSLABreachCount", i), "notification webhook minSLABreachCount must be zero or greater")
		}
		if webhook.MinConsecutiveSLABreaches < 0 {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].minConsecutiveSLABreaches", i), "notification webhook minConsecutiveSLABreaches must be zero or greater")
		}
		for _, environment := range webhook.Environments {
			if strings.TrimSpace(environment) == "" {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].environments", i), "notification webhook environments must not contain empty values")
			}
		}
		if strings.TrimSpace(webhook.MinSLABreachDuration) != "" {
			if _, err := time.ParseDuration(strings.TrimSpace(webhook.MinSLABreachDuration)); err != nil {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].minSLABreachDuration", i), "notification webhook minSLABreachDuration must use a valid duration format")
			}
		}
		switch strings.ToLower(strings.TrimSpace(webhook.MinSLABreachTier)) {
		case "", "warning", "elevated", "critical":
		default:
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].minSLABreachTier", i), "notification webhook minSLABreachTier must be warning, elevated, or critical")
		}
		if strings.TrimSpace(webhook.SLABreachCooldown) != "" {
			if _, err := time.ParseDuration(strings.TrimSpace(webhook.SLABreachCooldown)); err != nil {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].slaBreachCooldown", i), "notification webhook slaBreachCooldown must use a valid duration format")
			}
		}
		if strings.TrimSpace(webhook.LimitAlertProfile) != "" {
			if _, ok := cfg.Security.LimitAlertProfiles[strings.TrimSpace(webhook.LimitAlertProfile)]; !ok {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].limitAlertProfile", i), "notification webhook limitAlertProfile must reference a defined security.limitAlertProfiles entry")
			}
		}
		for _, profileName := range webhook.LimitClassDigestProfileChain {
			resolvedName := strings.TrimSpace(profileName)
			if resolvedName == "" {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].limitClassDigestProfileChain", i), "notification webhook limitClassDigestProfileChain must not contain empty profile names")
			}
			if _, ok := cfg.Security.LimitClassDigestProfiles[resolvedName]; !ok {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].limitClassDigestProfileChain", i), "notification webhook limitClassDigestProfileChain must reference defined security.limitClassDigestProfiles entries")
			}
		}
		if strings.TrimSpace(webhook.LimitClassDigestProfile) != "" {
			if _, ok := cfg.Security.LimitClassDigestProfiles[strings.TrimSpace(webhook.LimitClassDigestProfile)]; !ok {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].limitClassDigestProfile", i), "notification webhook limitClassDigestProfile must reference a defined security.limitClassDigestProfiles entry")
			}
		}
		if err := validateNotificationWebhookLimitAlertFilters(fmt.Sprintf("security.notificationWebhooks[%d]", i), webhook, cfg.Security.LimitAlertBucketClasses, cfg.Security.LimitClassDigestHiddenStrategyPolicyPresets); err != nil {
			return err
		}
		if strings.TrimSpace(webhook.RetryBackoff) != "" {
			if _, err := time.ParseDuration(strings.TrimSpace(webhook.RetryBackoff)); err != nil {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].retryBackoff", i), "notification webhook retryBackoff must use a valid duration format")
			}
		}
		if strings.TrimSpace(webhook.SignatureHeader) != "" && strings.TrimSpace(webhook.SigningSecret) == "" {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].signingSecret", i), "signingSecret is required when signatureHeader is configured")
		}
		if strings.TrimSpace(webhook.TimestampHeader) != "" && strings.TrimSpace(webhook.SigningSecret) == "" {
			return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].signingSecret", i), "signingSecret is required when timestampHeader is configured")
		}
		for _, event := range webhook.Events {
			if strings.TrimSpace(event) == "" {
				return errors.NewValidationError(fmt.Sprintf("security.notificationWebhooks[%d].events", i), "notification webhook events must not be empty")
			}
		}
	}

	for _, serviceConfig := range cfg.Services {
		for _, service := range serviceConfig.Services {
			for _, route := range service.Routes {
				if route.LimitAlertPolicy == nil {
					continue
				}
				for _, bucketPolicy := range route.LimitAlertPolicy.BucketPolicies {
					if bucketClass := strings.TrimSpace(bucketPolicy.BucketClass); bucketClass != "" {
						if _, ok := cfg.Security.LimitAlertBucketClasses[bucketClass]; !ok {
							return errors.NewValidationError("services.routes.limitAlertPolicy.bucketPolicies.bucketClass", "route limit alert bucketClass must reference a defined security.limitAlertBucketClasses entry")
						}
					}
					if presetName := strings.TrimSpace(bucketPolicy.Preset); presetName != "" {
						if _, ok := cfg.Security.LimiterClassPresets[presetName]; !ok {
							return errors.NewValidationError("services.routes.limitAlertPolicy.bucketPolicies.preset", "route limit alert preset must reference a defined security.limiterClassPresets entry")
						}
					}
				}
			}
		}
	}
	return nil
}
