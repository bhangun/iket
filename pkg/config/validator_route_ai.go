package config

import (
	"strings"
	"time"
)

var allowedAgentActionRisks = map[string]struct{}{
	"read_only":        {},
	"writes_data":      {},
	"external_message": {},
	"deletes_data":     {},
	"sends_money":      {},
	"privileged":       {},
}

func validateRouteAIPresets(ctx serviceValidationContext) error {
	route := ctx.route
	if err := validateAIPolicyPresetMap(ctx.routeField("aiPolicyPresets"), route.AIPolicyPresets); err != nil {
		return err
	}
	if presetName := strings.TrimSpace(route.AIPolicyPreset); presetName != "" {
		if !ctx.hasAIPolicyPreset(presetName) {
			return validationError(ctx.routeField("aiPolicyPreset"), "aiPolicyPreset must reference a defined aiPolicyPresets entry")
		}
	}
	for _, presetName := range route.AIPolicyPresetChain {
		resolvedName := strings.TrimSpace(presetName)
		if resolvedName == "" {
			return validationError(ctx.routeField("aiPolicyPresetChain"), "aiPolicyPresetChain must not contain empty preset names")
		}
		if !ctx.hasAIPolicyPreset(resolvedName) {
			return validationError(ctx.routeField("aiPolicyPresetChain"), "aiPolicyPresetChain must reference defined aiPolicyPresets entries")
		}
	}
	return nil
}

func (ctx serviceValidationContext) hasAIPolicyPreset(name string) bool {
	if _, ok := ctx.route.AIPolicyPresets[name]; ok {
		return true
	}
	if _, ok := ctx.service.AIPolicyPresets[name]; ok {
		return true
	}
	_, ok := ctx.cfg.AIPolicyPresets[name]
	return ok
}

func validateRouteAIRequestPolicy(ctx serviceValidationContext) error {
	route := ctx.route
	checks := []func() error{
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("allowedModels"), route.AllowedModels, "allowedModels must not contain empty values")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("modelField"), route.ModelField, "modelField must be a valid JSON field path")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("allowedToolNames"), route.AllowedToolNames, "allowedToolNames must not contain empty values")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("toolField"), route.ToolField, "toolField must be a valid JSON field path")
		},
		func() error {
			return validateNonNegativeInt(ctx.routeField("maxMessages"), route.MaxMessages, "maxMessages must be zero or greater")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("messagesField"), route.MessagesField, "messagesField must be a valid JSON field path")
		},
		func() error {
			return validateNonNegativeInt(ctx.routeField("maxToolCalls"), route.MaxToolCalls, "maxToolCalls must be zero or greater")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("toolCallsField"), route.ToolCallsField, "toolCallsField must be a valid JSON field path")
		},
		func() error {
			return validateNonNegativeInt(ctx.routeField("maxInputTokens"), route.MaxInputTokens, "maxInputTokens must be zero or greater")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("inputTokensField"), route.InputTokensField, "inputTokensField must be a valid JSON field path")
		},
		func() error {
			return validateNonNegativeInt(ctx.routeField("maxOutputTokens"), route.MaxOutputTokens, "maxOutputTokens must be zero or greater")
		},
		func() error {
			return validateJSONFieldPathIfSet(ctx.routeField("outputTokensField"), route.OutputTokensField, "outputTokensField must be a valid JSON field path")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("allowedUpstreamHosts"), route.AllowedUpstreamHosts, "allowedUpstreamHosts must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentContextHeaders"), route.AgentContextHeaders, "agentContextHeaders must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalHeaders"), route.AgentApprovalHeaders, "agentApprovalHeaders must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalIDHeaders"), route.AgentApprovalIDHeaders, "agentApprovalIDHeaders must not contain empty values")
		},
		func() error {
			return validateAgentActionRiskSlice(ctx.routeField("agentApprovalRequiredRisks"), route.AgentApprovalRequiredRisks, "agentApprovalRequiredRisks")
		},
		func() error {
			return validateNonEmptyStringMap(ctx.routeField("agentApprovalContextHeaders"), route.AgentApprovalContextHeaders, "agentApprovalContextHeaders must not contain empty header names or values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalRiskHeaders"), route.AgentApprovalRiskHeaders, "agentApprovalRiskHeaders must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalActionIDHeaders"), route.AgentApprovalActionIDHeaders, "agentApprovalActionIDHeaders must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalRequestBodyHashHeaders"), route.AgentApprovalRequestBodyHashHeaders, "agentApprovalRequestBodyHashHeaders must not contain empty values")
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentApprovalIssuedAtHeaders"), route.AgentApprovalIssuedAtHeaders, "agentApprovalIssuedAtHeaders must not contain empty values")
		},
		func() error {
			return validateOptionalPositiveDuration(ctx.routeField("agentApprovalMaxAge"), route.AgentApprovalMaxAge, "agentApprovalMaxAge must use a positive duration format")
		},
		func() error {
			return validateOptionalPositiveDuration(ctx.routeField("agentApprovalIDReplayWindow"), route.AgentApprovalIDReplayWindow, "agentApprovalIDReplayWindow must use a positive duration format")
		},
		func() error {
			return validateAgentReplayMaxEntries(ctx.routeField("agentApprovalIDReplayMaxEntries"), route.AgentApprovalIDReplayMaxEntries, route.RejectDuplicateAgentApprovalID, route.AgentApprovalIDReplayWindow, "agentApprovalIDReplayMaxEntries must be zero or greater", "agentApprovalIDReplayMaxEntries requires rejectDuplicateAgentApprovalID or agentApprovalIDReplayWindow")
		},
		func() error {
			return validateAgentApprovalReplayRequiresApproval(ctx.routeField("agentApprovalIDReplayWindow"), route.RequireAgentApproval, route.AgentApprovalRequiredRisks, route.RejectDuplicateAgentApprovalID, route.AgentApprovalIDReplayWindow)
		},
		func() error {
			return validateRouteAgentApprovalSignature(ctx)
		},
		func() error {
			return validateNonEmptyStringSlice(ctx.routeField("agentActionIDHeaders"), route.AgentActionIDHeaders, "agentActionIDHeaders must not contain empty values")
		},
		func() error {
			return validateOptionalPositiveDuration(ctx.routeField("agentActionIDReplayWindow"), route.AgentActionIDReplayWindow, "agentActionIDReplayWindow must use a positive duration format")
		},
		func() error {
			return validateAgentReplayMaxEntries(ctx.routeField("agentActionIDReplayMaxEntries"), route.AgentActionIDReplayMaxEntries, route.RejectDuplicateAgentActionID, route.AgentActionIDReplayWindow, "agentActionIDReplayMaxEntries must be zero or greater", "agentActionIDReplayMaxEntries requires rejectDuplicateAgentActionID or agentActionIDReplayWindow")
		},
		func() error {
			return validateAgentActionRisk(ctx.routeField("agentActionRisk"), route.AgentActionRisk)
		},
	}
	for _, check := range checks {
		if err := check(); err != nil {
			return err
		}
	}
	return nil
}

func validateRouteAgentApprovalSignature(ctx serviceValidationContext) error {
	route := ctx.route
	secret := strings.TrimSpace(route.AgentApprovalSignatureSecret)
	secretEnv := strings.TrimSpace(route.AgentApprovalSignatureSecretEnv)
	hasSecretSource := secret != "" || secretEnv != "" || len(route.AgentApprovalSignatureKeys) > 0
	if err := validateAgentApprovalSignatureKeys(ctx.routeField("agentApprovalSignatureKeys"), route.AgentApprovalSignatureKeys); err != nil {
		return err
	}
	if err := validateAgentApprovalSignatureKeyID(ctx.routeField("agentApprovalSignatureKeyID"), route.AgentApprovalSignatureKeyID, route.AgentApprovalSignatureKeys); err != nil {
		return err
	}
	if err := validateNonEmptyStringSlice(ctx.routeField("agentApprovalSignaturePreviousSecrets"), route.AgentApprovalSignaturePreviousSecrets, "agentApprovalSignaturePreviousSecrets must not contain empty values"); err != nil {
		return err
	}
	if err := validateNonEmptyStringSlice(ctx.routeField("agentApprovalSignaturePreviousSecretEnvs"), route.AgentApprovalSignaturePreviousSecretEnvs, "agentApprovalSignaturePreviousSecretEnvs must not contain empty values"); err != nil {
		return err
	}
	if route.RequireAgentApprovalSignature && !hasSecretSource {
		return validationError(ctx.routeField("agentApprovalSignatureSecret"), "agentApprovalSignatureSecret or agentApprovalSignatureSecretEnv is required when requireAgentApprovalSignature is true")
	}
	if strings.TrimSpace(route.AgentApprovalSignatureHeader) != "" && !hasSecretSource {
		return validationError(ctx.routeField("agentApprovalSignatureSecret"), "agentApprovalSignatureSecret or agentApprovalSignatureSecretEnv is required when agentApprovalSignatureHeader is configured")
	}
	if strings.TrimSpace(route.AgentApprovalSignatureTimestampHeader) != "" && !hasSecretSource {
		return validationError(ctx.routeField("agentApprovalSignatureSecret"), "agentApprovalSignatureSecret or agentApprovalSignatureSecretEnv is required when agentApprovalSignatureTimestampHeader is configured")
	}
	if strings.TrimSpace(route.AgentApprovalSignatureMaxAge) != "" && !hasSecretSource {
		return validationError(ctx.routeField("agentApprovalSignatureSecret"), "agentApprovalSignatureSecret or agentApprovalSignatureSecretEnv is required when agentApprovalSignatureMaxAge is configured")
	}
	return validateOptionalPositiveDuration(ctx.routeField("agentApprovalSignatureMaxAge"), route.AgentApprovalSignatureMaxAge, "agentApprovalSignatureMaxAge must use a positive duration format")
}

func validateAgentApprovalSignatureKeys(field string, keys map[string]AgentApprovalSignatureKeyConfig) error {
	for keyID, key := range keys {
		if strings.TrimSpace(keyID) == "" {
			return validationError(field, "agentApprovalSignatureKeys must not contain empty key ids")
		}
		if strings.TrimSpace(key.Secret) == "" && strings.TrimSpace(key.SecretEnv) == "" {
			return validationError(field, "agentApprovalSignatureKeys entries must define secret or secretEnv")
		}
		if err := validateAgentApprovalSignatureKeyLifecycle(field, key); err != nil {
			return err
		}
	}
	return nil
}

func validateAgentApprovalReplayRequiresApproval(field string, requireApproval bool, requiredRisks []string, rejectDuplicate bool, replayWindow string) error {
	if !rejectDuplicate && strings.TrimSpace(replayWindow) == "" {
		return nil
	}
	if requireApproval || len(requiredRisks) > 0 {
		return nil
	}
	return validationError(field, "agentApprovalIDReplayWindow or rejectDuplicateAgentApprovalID requires requireAgentApproval or agentApprovalRequiredRisks")
}

func validateAgentReplayMaxEntries(field string, maxEntries int, rejectDuplicate bool, replayWindow string, invalidMessage string, dependencyMessage string) error {
	if maxEntries < 0 {
		return validationError(field, invalidMessage)
	}
	if maxEntries == 0 || rejectDuplicate || strings.TrimSpace(replayWindow) != "" {
		return nil
	}
	return validationError(field, dependencyMessage)
}

func validateAgentApprovalSignatureKeyID(field string, keyID string, keys map[string]AgentApprovalSignatureKeyConfig) error {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" || len(keys) == 0 {
		return nil
	}
	for configuredKeyID := range keys {
		if strings.EqualFold(strings.TrimSpace(configuredKeyID), keyID) {
			return nil
		}
	}
	return validationError(field, "agentApprovalSignatureKeyID must reference a defined agentApprovalSignatureKeys entry")
}

func validateAgentApprovalSignatureKeyLifecycle(field string, key AgentApprovalSignatureKeyConfig) error {
	notBefore, hasNotBefore, err := parseOptionalAgentApprovalSignatureKeyTime(key.NotBefore)
	if err != nil {
		return validationError(field, "agentApprovalSignatureKeys notBefore must use RFC3339 timestamp format")
	}
	notAfter, hasNotAfter, err := parseOptionalAgentApprovalSignatureKeyTime(key.NotAfter)
	if err != nil {
		return validationError(field, "agentApprovalSignatureKeys notAfter must use RFC3339 timestamp format")
	}
	if hasNotBefore && hasNotAfter && !notBefore.Before(notAfter) {
		return validationError(field, "agentApprovalSignatureKeys notBefore must be before notAfter")
	}
	return nil
}

func parseOptionalAgentApprovalSignatureKeyTime(value string) (time.Time, bool, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, false, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false, err
	}
	return parsed.UTC(), true, nil
}

func validateNonEmptyStringMap(field string, values map[string]string, message string) error {
	for key, value := range values {
		if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
			return validationError(field, message)
		}
	}
	return nil
}

func validateAgentActionRisk(field string, value string) error {
	risk := strings.ToLower(strings.TrimSpace(value))
	if risk == "" {
		return nil
	}
	if _, ok := allowedAgentActionRisks[risk]; !ok {
		return validationError(field, "agentActionRisk must be read_only, writes_data, external_message, deletes_data, sends_money, or privileged")
	}
	return nil
}

func validateAgentActionRiskSlice(field string, values []string, label string) error {
	for _, value := range values {
		risk := strings.ToLower(strings.TrimSpace(value))
		if risk == "" {
			return validationError(field, label+" must not contain empty values")
		}
		if _, ok := allowedAgentActionRisks[risk]; !ok {
			return validationError(field, label+" must only contain read_only, writes_data, external_message, deletes_data, sends_money, or privileged")
		}
	}
	return nil
}

func validateJSONFieldPathIfSet(field, value, message string) error {
	if strings.TrimSpace(value) != "" && !isValidJSONFieldPath(value, false) {
		return validationError(field, message)
	}
	return nil
}

func validateNonNegativeInt(field string, value int, message string) error {
	if value < 0 {
		return validationError(field, message)
	}
	return nil
}
